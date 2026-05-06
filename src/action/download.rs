use std::collections::HashSet;
use std::fs::{create_dir_all, File};
use std::io::{self, Error as IoError, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use reqwest::{blocking::Response, header::AUTHORIZATION};
use thiserror::Error;

use super::metadata::{Error as MetadataError, Metadata as MetadataAction, MetadataResponse};
use crate::api::request::{ensure_success, ResponseError};
use crate::api::url::UrlBuilder;
use crate::api::Version;
use crate::client::Client;
use crate::crypto::key_set::KeySet;
use crate::crypto::sig::signature_encoded;
use crate::file::metadata::ManifestFile;
use crate::file::remote_file::RemoteFile;
#[cfg(feature = "send3")]
use crate::pipe::crypto::EceCrypt;
#[cfg(feature = "send2")]
use crate::pipe::crypto::GcmCrypt;
use crate::pipe::{
    prelude::*,
    progress::{ProgressPipe, ProgressReporter},
};

/// A file download action to a Send server.
///
/// This action is compatible with both Firefox Send v2 and v3, but the server API version to use
/// must be explicitly given due to a version specific download method.
pub struct Download<'a> {
    /// The server API version to use when downloading the file.
    version: Version,

    /// The remote file to download.
    file: &'a RemoteFile,

    /// The target file or directory, to download the file to.
    target: PathBuf,

    /// An optional password to decrypt a protected file.
    password: Option<String>,

    /// Check whether the file exists (recommended).
    check_exists: bool,

    /// The metadata response to work with,
    /// which will skip the internal metadata request.
    metadata_response: Option<MetadataResponse>,
}

impl<'a> Download<'a> {
    /// Construct a new download action for the given remote file.
    /// It is recommended to check whether the file exists,
    /// unless that is already done.
    pub fn new(
        version: Version,
        file: &'a RemoteFile,
        target: PathBuf,
        password: Option<String>,
        check_exists: bool,
        metadata_response: Option<MetadataResponse>,
    ) -> Self {
        Self {
            version,
            file,
            target,
            password,
            check_exists,
            metadata_response,
        }
    }

    /// Invoke the download action.
    pub fn invoke(
        mut self,
        client: &Client,
        reporter: Option<Arc<Mutex<dyn ProgressReporter>>>,
    ) -> Result<(), Error> {
        // Create a key set for the file
        let mut key = KeySet::from(self.file, self.password.as_ref());

        // Get the metadata, or fetch the file metadata,
        // then update the input vector in the key set
        let metadata: MetadataResponse = if self.metadata_response.is_some() {
            self.metadata_response.take().unwrap()
        } else {
            MetadataAction::new(self.file, self.password.clone(), self.check_exists)
                .invoke(&client)?
        };

        // Set the input vector if known, depending on the API version
        if let Some(nonce) = metadata.metadata().iv() {
            key.set_nonce(nonce);
        }

        // Create the file reader for downloading
        let (reader, len) = self.create_file_reader(&key, &metadata, &client)?;

        let out: Box<dyn Write> = if let Some(parts) = self.multi_file_parts(&metadata)? {
            let dir = self.decide_multi_file_dir(metadata.metadata().name())?;
            Box::new(SplitFileWriter::new(dir, &parts)?)
        } else {
            // Decide what actual file target to use
            let path = self.decide_path(metadata.metadata().name());
            let path_str = path.to_str().unwrap_or("?").to_owned();

            // Open the file we will write to
            // TODO: this should become a temporary file first
            // TODO: use the uploaded file name as default
            Box::new(
                File::create(path)
                    .map_err(|err| Error::File(path_str.clone(), FileError::Create(err)))?,
            )
        };

        // Create the file writer
        let writer = self
            .create_writer(out, len, &key, reporter.clone())
            .map_err(|err| Error::File(metadata.metadata().name().to_owned(), err))?;

        // Download the file
        self.download(reader, writer, len, reporter)?;

        // TODO: return the file path
        // TODO: return the new remote state (does it still exist remote)

        Ok(())
    }

    /// Get the manifest-backed parts for a multi-file Send v3 share.
    fn multi_file_parts(
        &self,
        metadata: &MetadataResponse,
    ) -> Result<Option<Vec<DownloadPart>>, Error> {
        let manifest_files = metadata.metadata().manifest_files();
        if manifest_files.len() <= 1 {
            return Ok(None);
        }

        let mut total = 0u64;
        let mut parts = Vec::with_capacity(manifest_files.len());
        for file in manifest_files {
            total = total
                .checked_add(file.size())
                .ok_or_else(|| Error::Manifest("manifest file sizes overflowed".to_owned()))?;
            parts.push(DownloadPart::from_manifest_file(file));
        }

        if total != metadata.size() {
            return Err(Error::Manifest(format!(
                "manifest file sizes ({}) do not match download size ({})",
                total,
                metadata.size()
            )));
        }

        Ok(Some(parts))
    }

    /// Decide which directory receives files from a multi-file share.
    fn decide_multi_file_dir(&self, name_hint: &str) -> Result<PathBuf, Error> {
        let dir = if self.target.is_dir() {
            self.target.join(safe_manifest_path(name_hint)?)
        } else {
            self.target.clone()
        };
        let dir_str = dir.to_str().unwrap_or("?").to_owned();
        create_dir_all(&dir).map_err(|err| Error::File(dir_str, FileError::Create(err)))?;
        Ok(dir)
    }

    /// Decide what path we will download the file to.
    ///
    /// A target file or directory, and a file name hint must be given.
    /// The name hint can be derived from the retrieved metadata on this file.
    ///
    /// The name hint is used as file name, if a directory was given.
    fn decide_path(&self, name_hint: &str) -> PathBuf {
        // Return the target if it is an existing file
        if self.target.is_file() {
            return self.target.clone();
        }

        // Append the name hint if this is a directory
        if self.target.is_dir() {
            return self.target.join(name_hint);
        }

        // Return if the parent is an existing directory
        if self.target.parent().map(|p| p.is_dir()).unwrap_or(false) {
            return self.target.clone();
        }

        // TODO: are these todos below already implemented in CLI client?
        // TODO: canonicalize the path when possible
        // TODO: allow using `file.toml` as target without directory indication
        // TODO: return a nice error here as the path may be invalid
        // TODO: maybe prompt the user to create the directory
        panic!("Invalid (non-existing) output path given, not yet supported");
    }

    /// Make a download request, and create a reader that downloads the
    /// encrypted file.
    ///
    /// The response representing the file reader is returned along with the
    /// length of the reader content.
    fn create_file_reader(
        &self,
        key: &KeySet,
        metadata: &MetadataResponse,
        client: &Client,
    ) -> Result<(Response, u64), DownloadError> {
        // Compute the cryptographic signature
        let sig = signature_encoded(key.auth_key().unwrap(), metadata.nonce())
            .map_err(|_| DownloadError::ComputeSignature)?;

        // Build and send the download request
        let response = client
            .get(UrlBuilder::api_download(self.file))
            .header(AUTHORIZATION.as_str(), format!("send-v1 {}", sig))
            .send()
            .map_err(|_| DownloadError::Request)?;

        // Ensure the response is successful
        ensure_success(&response).map_err(DownloadError::Response)?;

        // Get the content length
        // TODO: make sure there is enough disk space
        let len = metadata.size();

        Ok((response, len))
    }

    /// Create a file writer.
    ///
    /// This writer will will decrypt the input on the fly, and writes the
    /// decrypted data to the given file.
    fn create_writer(
        &self,
        file: Box<dyn Write>,
        len: u64,
        key: &KeySet,
        reporter: Option<Arc<Mutex<dyn ProgressReporter>>>,
    ) -> Result<Box<dyn Write>, FileError> {
        // Build the decrypting file writer for the selected server API version
        let writer: Box<dyn Write> = match self.version {
            #[cfg(feature = "send2")]
            Version::V2 => {
                let decrypt = GcmCrypt::decrypt(len as usize, key.file_key().unwrap(), key.nonce());
                let writer = decrypt.writer(file);
                Box::new(writer)
            }
            #[cfg(feature = "send3")]
            Version::V3 => {
                let ikm = key.secret().to_vec();
                let decrypt = EceCrypt::decrypt(len as usize, ikm);
                let writer = decrypt.writer(file);
                Box::new(writer)
            }
        };

        // Build the progress pipe file writer
        let progress = ProgressPipe::zero(len as u64, reporter);
        let writer = progress.writer(writer);

        Ok(Box::new(writer))
    }

    /// Download the file from the reader, and write it to the writer.
    /// The length of the file must also be given.
    /// The status will be reported to the given progress reporter.
    fn download<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        len: u64,
        reporter: Option<Arc<Mutex<dyn ProgressReporter>>>,
    ) -> Result<(), DownloadError>
    where
        R: Read,
        W: Write,
    {
        // Start the writer
        if let Some(reporter) = reporter.as_ref() {
            reporter
                .lock()
                .map_err(|_| DownloadError::Progress)?
                .start(len);
        }

        // Write to the output file
        io::copy(&mut reader, &mut writer).map_err(|_| DownloadError::Download)?;

        // Finish
        if let Some(reporter) = reporter.as_ref() {
            reporter
                .lock()
                .map_err(|_| DownloadError::Progress)?
                .finish();
        }

        Ok(())
    }
}

struct DownloadPart {
    name: String,
    size: u64,
}

impl DownloadPart {
    fn from_manifest_file(file: &ManifestFile) -> Self {
        Self {
            name: file.name().to_owned(),
            size: file.size(),
        }
    }
}

struct SplitFile {
    file: File,
    remaining: u64,
}

struct SplitFileWriter {
    files: Vec<SplitFile>,
    index: usize,
}

impl SplitFileWriter {
    fn new(root: PathBuf, parts: &[DownloadPart]) -> Result<Self, Error> {
        let mut seen = HashSet::new();
        let mut files = Vec::with_capacity(parts.len());
        for part in parts {
            let rel = safe_manifest_path(&part.name)?;
            if !seen.insert(rel.clone()) {
                return Err(Error::Manifest(format!(
                    "duplicate manifest file path '{}'",
                    rel.to_string_lossy()
                )));
            }

            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                let parent_str = parent.to_str().unwrap_or("?").to_owned();
                create_dir_all(parent)
                    .map_err(|err| Error::File(parent_str, FileError::Create(err)))?;
            }

            let path_str = path.to_str().unwrap_or("?").to_owned();
            let file =
                File::create(path).map_err(|err| Error::File(path_str, FileError::Create(err)))?;
            files.push(SplitFile {
                file,
                remaining: part.size,
            });
        }

        Ok(Self { files, index: 0 })
    }
}

impl Write for SplitFileWriter {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let original_len = buf.len();
        while !buf.is_empty() {
            while self
                .files
                .get(self.index)
                .map(|file| file.remaining == 0)
                .unwrap_or(false)
            {
                self.index += 1;
            }

            let current = self.files.get_mut(self.index).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "download exceeded manifest file sizes",
                )
            })?;

            let limit = current.remaining.min(buf.len() as u64) as usize;
            let written = current.file.write(&buf[..limit])?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write manifest file part",
                ));
            }
            current.remaining -= written as u64;
            buf = &buf[written..];
        }

        Ok(original_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        for file in &mut self.files {
            file.file.flush()?;
        }
        Ok(())
    }
}

fn safe_manifest_path(name: &str) -> Result<PathBuf, Error> {
    let path = Path::new(name);
    if path.is_absolute() {
        return Err(Error::Manifest(format!(
            "manifest file path '{}' must be relative",
            name
        )));
    }

    let mut safe = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => safe.push(part),
            Component::CurDir => {}
            _ => {
                return Err(Error::Manifest(format!(
                    "manifest file path '{}' contains unsafe components",
                    name
                )))
            }
        }
    }

    if safe.as_os_str().is_empty() {
        return Err(Error::Manifest("manifest file path is empty".to_owned()));
    }

    Ok(safe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn split_file_writer_writes_manifest_parts() {
        let root = temp_dir("ffsend-split-parts");
        let parts = vec![
            DownloadPart {
                name: "first.txt".to_owned(),
                size: 5,
            },
            DownloadPart {
                name: "nested/second.txt".to_owned(),
                size: 5,
            },
            DownloadPart {
                name: "third.txt".to_owned(),
                size: 1,
            },
        ];

        let mut writer = SplitFileWriter::new(root.clone(), &parts).unwrap();
        writer.write_all(b"hello").unwrap();
        writer.write_all(b"world!").unwrap();
        writer.flush().unwrap();

        assert_eq!(std::fs::read(root.join("first.txt")).unwrap(), b"hello");
        assert_eq!(
            std::fs::read(root.join("nested").join("second.txt")).unwrap(),
            b"world"
        );
        assert_eq!(std::fs::read(root.join("third.txt")).unwrap(), b"!");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn safe_manifest_path_rejects_traversal() {
        assert!(safe_manifest_path("../secret.txt").is_err());
        assert!(safe_manifest_path("/secret.txt").is_err());
        assert!(safe_manifest_path("").is_err());
        assert_eq!(
            safe_manifest_path("./logs/proxy.log").unwrap(),
            PathBuf::from("logs/proxy.log")
        );
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), nonce));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

#[derive(Error, Debug)]
pub enum Error {
    /// An error occurred while fetching the metadata of the file.
    /// This step is required in order to succsessfully decrypt the
    /// file that will be downloaded.
    #[error("failed to fetch file metadata")]
    Meta(#[from] MetadataError),

    /// The given Send file has expired, or did never exist in the first place.
    /// Therefore the file could not be downloaded.
    #[error("the file has expired or did never exist")]
    Expired,

    /// A password is required, but was not given.
    #[error("missing password, password required")]
    PasswordRequired,

    /// An error occurred while downloading the file.
    #[error("failed to download the file")]
    Download(#[from] DownloadError),

    /// An error occurred while decrypting the downloaded file.
    #[error("failed to decrypt the downloaded file")]
    Decrypt,

    /// An error occurred while opening or writing to the target file.
    // TODO: show what file this is about
    #[error("couldn't use the target file at '{}'", _0)]
    File(String, #[source] FileError),

    /// The Send v3 metadata manifest could not be used safely.
    #[error("invalid file manifest: {}", _0)]
    Manifest(String),
}

#[derive(Error, Debug)]
pub enum DownloadError {
    /// An error occurred while computing the cryptographic signature used for
    /// downloading the file.
    #[error("failed to compute cryptographic signature")]
    ComputeSignature,

    /// Sending the request to download the file failed.
    #[error("failed to request file download")]
    Request,

    /// The server responded with an error while requesting the file download.
    #[error("bad response from server while requesting download")]
    Response(#[from] ResponseError),

    /// Failed to start or update the downloading progress, because of this the
    /// download can't continue.
    #[error("failed to update download progress")]
    Progress,

    /// The actual download and decryption process the server.
    /// This covers reading the file from the server, decrypting the file,
    /// and writing it to the file system.
    #[error("failed to download the file")]
    Download,
    // /// Verifying the downloaded file failed.
    // #[error("file verification failed")]
    // Verify,
}

#[derive(Error, Debug)]
pub enum FileError {
    /// An error occurred while creating or opening the file to write to.
    #[error("failed to create or replace the file")]
    Create(#[from] IoError),

    /// Failed to create an encrypted writer for the file, which is used to
    /// decrypt the downloaded file.
    #[error("failed to create file decryptor")]
    EncryptedWriter,
}
