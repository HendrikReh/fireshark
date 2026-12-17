//! The key is supplied outside the database. Only sealed pcapng sections reach SQLite.
use super::*;
use crate::store::Record;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn random(data: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(data)
        .map_err(|_| Error::Invalid("system random source unavailable"))
}

pub fn keygen(path: &Path) -> Result<()> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    random(&mut *bytes)?;
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.write(true).create_new(true).open(path)?;
    file.write_all(&*bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) struct Key {
    pub id: [u8; 32],
    key: LessSafeKey,
}

fn context(r: &Record<'_>) -> Aad<Vec<u8>> {
    Aad::from(format!("fireshark/1:{}:{}:{}:{}", r.run, r.first, r.last, r.frames).into_bytes())
}

impl Key {
    pub fn load(path: &Path, dir: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path.canonicalize()?.starts_with(dir.canonicalize()?)
            || !path.symlink_metadata()?.is_file()
        {
            return Err(Error::Invalid(
                "use a regular absolute key file outside the recording directory",
            ));
        }
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.read(true).open(path)?;
        let metadata = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions.
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
                || metadata.nlink() != 1
            {
                return Err(Error::Invalid("key file must be private and owner-only"));
            }
        }
        if metadata.len() != 32 {
            return Err(Error::Invalid("expected a 32-byte packet key"));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        file.read_exact(&mut *bytes)?;
        let id = Sha256::digest(bytes.as_slice()).into();
        let k = UnboundKey::new(&aead::AES_256_GCM, &*bytes)
            .map_err(|_| Error::Invalid("invalid key"))?;
        Ok(Self {
            id,
            key: LessSafeKey::new(k),
        })
    }

    pub fn seal(&self, r: &Record<'_>, mut section: Vec<u8>) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        random(&mut nonce)?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                context(r),
                &mut section,
            )
            .map_err(|_| Error::Invalid("packet encryption failed"))?;
        #[cfg(test)]
        crate::packets::profile::encrypted();
        let mut body = Vec::with_capacity(44 + section.len());
        body.extend([0; 32]);
        body.extend(nonce);
        body.extend(section);
        let hash = Sha256::digest(&body[32..]);
        body[..32].copy_from_slice(&hash);
        Ok(body)
    }

    pub fn decrypt<'a>(&self, r: &Record<'_>, body: &'a mut [u8]) -> Result<&'a [u8]> {
        if body.len() < 60 || Sha256::digest(&body[32..])[..] != body[..32] {
            return Err(Error::Invalid("segment SHA-256 mismatch"));
        }
        let nonce = Nonce::try_assume_unique_for_key(&body[32..44])
            .map_err(|_| Error::Invalid("invalid segment"))?;
        let plain = self
            .key
            .open_in_place(nonce, context(r), &mut body[44..])
            .map_err(|_| Error::Invalid("segment authentication failed"))?;
        Ok(plain)
    }
}
