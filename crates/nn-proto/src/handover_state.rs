//! Lot 2.4b (the fix round of #662, F4): the new agent's word to the
//! installer during an upgrade's handover — how far it went — signed with
//! the agent's key, bound to the trusted-installer window's generation and
//! to the boot.
//!
//! Why signed: the word sits in `/run/northnarrow/handover.state`, a
//! directory any root may write. `install.sh --upgrade` read its first line
//! raw: a root outside the window that wrote `alone …` there made the
//! installer remove the old set before the new one was attached (the gap
//! this lot closes), `released …` made it commit an upgrade the new agent
//! could still refuse. The installer now reads it only through `nn-admin
//! handover-state`, which verifies the signature with the agent's
//! `agent.sig.pub` and the window and boot it is for ([`judge`]); anything
//! else is `unknown`, and `unknown` never removes the old set.
//!
//! The format: a magic line, the state line, the boot id, then one
//! signature line over every byte before it.
//!
//! ```text
//! northnarrow-handover-state 1
//! state kept 7 the self-test: inconclusive
//! boot_id 3f0c…
//! sig <128 hex>
//! ```

use alloc::format;
use alloc::string::{String, ToString};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

/// The first line.
pub const MAGIC: &str = "northnarrow-handover-state 1";

/// The longest state read or written (bytes).
pub const MAX_BYTES: usize = 4096;

/// The longest reason a `kept` or `alone` state carries (characters).
pub const WHY_MAX: usize = 1024;

/// How far the handover went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The new start attached (its set pinned in its own root) with the
    /// predecessor's set adopted.
    Attached(u64),
    /// The proof made: the predecessor's pins are being released.
    Releasing(u64),
    /// Released: only the new start's set is attached.
    Released(u64),
    /// Not released (why): the predecessor's set stays enforcing.
    Kept(u64, String),
    /// Not taken (why): the new start runs alone on its own set, attached
    /// and self-tested; the installer removes the leftover.
    Alone(u64, String),
}

/// A reason on one line: control characters as spaces, at most
/// [`WHY_MAX`] characters.
fn one_line(why: &str) -> String {
    why.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(WHY_MAX)
        .collect()
}

impl State {
    /// Its line (no newline): `<word> <generation>[ <why>]`.
    pub fn line(&self) -> String {
        match self {
            State::Attached(g) => format!("attached {g}"),
            State::Releasing(g) => format!("releasing {g}"),
            State::Released(g) => format!("released {g}"),
            State::Kept(g, why) => format!("kept {g} {}", one_line(why)),
            State::Alone(g, why) => format!("alone {g} {}", one_line(why)),
        }
    }

    /// The state a line says, `None` for another text.
    pub fn parse(line: &str) -> Option<State> {
        let mut w = line.splitn(3, ' ');
        let (word, g) = (w.next()?, w.next()?.parse::<u64>().ok()?);
        let why = || w.clone().next().unwrap_or("").to_string();
        Some(match word {
            "attached" => State::Attached(g),
            "releasing" => State::Releasing(g),
            "released" => State::Released(g),
            "kept" => State::Kept(g, why()),
            "alone" => State::Alone(g, why()),
            _ => return None,
        })
    }

    /// The window's generation.
    pub fn generation(&self) -> u64 {
        match self {
            State::Attached(g)
            | State::Releasing(g)
            | State::Released(g)
            | State::Kept(g, _)
            | State::Alone(g, _) => *g,
        }
    }

    /// The signed body for the boot `boot_id`, or why it cannot be named.
    pub fn body(&self, boot_id: &str) -> Result<String, String> {
        if boot_id.is_empty() || boot_id.chars().any(|c| !c.is_ascii_graphic()) {
            return Err(format!("the boot id {boot_id:?} cannot be named"));
        }
        Ok(format!(
            "{MAGIC}\nstate {}\nboot_id {boot_id}\n",
            self.line()
        ))
    }

    /// The body and its signature line, signed by `sign` (the agent's key).
    pub fn signed_with(
        &self,
        boot_id: &str,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<String, String> {
        let body = self.body(boot_id)?;
        let sig = sign(body.as_bytes());
        let text = format!("{body}sig {}\n", hex::encode(sig.to_bytes()));
        if text.len() > MAX_BYTES {
            return Err(format!(
                "the state is {} bytes, over {MAX_BYTES}",
                text.len()
            ));
        }
        Ok(text)
    }
}

/// The state `text` says for the installer of the window `generation` in
/// the boot `boot_id`, its signature verified with the agent's `key` over
/// every byte before its last line — or why it is `unknown`: another
/// format, no or another key's signature, another boot's, another window's.
pub fn judge(
    text: &[u8],
    key: &VerifyingKey,
    generation: u64,
    boot_id: &str,
) -> Result<State, String> {
    if text.len() > MAX_BYTES {
        return Err(format!(
            "the state is {} bytes, over {MAX_BYTES}",
            text.len()
        ));
    }
    let text = core::str::from_utf8(text).map_err(|_| "the state is not text".to_string())?;
    let body_end = text
        .trim_end_matches('\n')
        .rfind('\n')
        .map(|i| i + 1)
        .ok_or("the state has no signature line")?;
    let (body, last) = text.split_at(body_end);
    let hex_sig = last
        .trim_end_matches('\n')
        .strip_prefix("sig ")
        .ok_or("the state's last line is no signature")?;
    let raw = hex::decode(hex_sig).map_err(|e| format!("the state's signature: {e}"))?;
    let sig = Signature::from_slice(&raw).map_err(|e| format!("the state's signature: {e}"))?;
    key.verify(body.as_bytes(), &sig)
        .map_err(|_| "the state's signature is not the agent key's".to_string())?;
    let mut lines = body.lines();
    if lines.next() != Some(MAGIC) {
        return Err("the state's first line is not its format's".to_string());
    }
    let state = lines
        .next()
        .and_then(|l| l.strip_prefix("state "))
        .and_then(State::parse)
        .ok_or("the state's word is not one the installer knows")?;
    let boot = lines
        .next()
        .and_then(|l| l.strip_prefix("boot_id "))
        .ok_or("the state names no boot")?;
    if lines.next().is_some() {
        return Err("the state has a line past its boot id".to_string());
    }
    if boot != boot_id {
        return Err(format!("the state is another boot's ({boot})"));
    }
    if state.generation() != generation {
        return Err(format!(
            "the state is the window {}'s, not this window's ({generation})",
            state.generation()
        ));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    const BOOT: &str = "6c1e5e4e-0000-4000-8000-000000000001";

    /// Named test (fix round of #662, F4): only the agent's signed state of
    /// this window and this boot is read; a raw line (what install.sh read
    /// before), another key's, another window's, another boot's or one
    /// changed after its signature is `unknown`.
    #[test]
    fn the_installer_reads_only_the_agent_s_signed_state_of_its_window_and_boot() {
        let k = key(7);
        let pk = k.verifying_key();
        for s in [
            State::Attached(9),
            State::Releasing(9),
            State::Released(9),
            State::Kept(9, "the self-test: inconclusive\nsecond line".to_string()),
            State::Alone(9, "its manifest: a bad signature".to_string()),
        ] {
            let text = s.signed_with(BOOT, |m| k.sign(m)).unwrap();
            let got = judge(text.as_bytes(), &pk, 9, BOOT).unwrap();
            assert_eq!(got.line(), s.line());
            assert!(!got.line().contains('\n'));
            // another window's, another boot's
            assert!(
                judge(text.as_bytes(), &pk, 10, BOOT)
                    .unwrap_err()
                    .contains("window 9")
            );
            assert!(
                judge(text.as_bytes(), &pk, 9, "other-boot")
                    .unwrap_err()
                    .contains("another boot")
            );
            // another key's
            let forged = s.signed_with(BOOT, |m| key(8).sign(m)).unwrap();
            assert!(
                judge(forged.as_bytes(), &pk, 9, BOOT)
                    .unwrap_err()
                    .contains("not the agent key")
            );
            // a word changed after the signature
            let changed = text.replacen("state ", "state x", 1);
            assert!(judge(changed.as_bytes(), &pk, 9, BOOT).is_err());
        }
        // the raw words install.sh trusted before
        for raw in [
            "alone 9 x\n",
            "released 9\n",
            "kept 9 x\n",
            "attached 9\n",
            "",
        ] {
            assert!(judge(raw.as_bytes(), &pk, 9, BOOT).is_err(), "{raw:?}");
        }
        // a signed body with a word the installer does not know
        let body = format!("{MAGIC}\nstate gone 9\nboot_id {BOOT}\n");
        let text = format!(
            "{body}sig {}\n",
            hex::encode(k.sign(body.as_bytes()).to_bytes())
        );
        assert!(
            judge(text.as_bytes(), &pk, 9, BOOT)
                .unwrap_err()
                .contains("word")
        );
        // too long
        let long = alloc::vec![b'a'; MAX_BYTES + 1];
        assert!(judge(&long, &pk, 9, BOOT).is_err());
        // a reason is cut to its bound, the state still fits
        let s = State::Kept(9, "x".repeat(WHY_MAX * 3));
        let text = s.signed_with(BOOT, |m| k.sign(m)).unwrap();
        assert!(text.len() <= MAX_BYTES);
        assert!(State::Kept(9, String::new()).body("bad id").is_err());
    }
}
