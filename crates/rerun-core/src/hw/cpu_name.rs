//! The processor name from the raw `CPUID` brand string (P5-CPUMAP N-1).
//!
//! Display only (ADR 0015): never a `when` key, never matched on, never part of a fingerprint.
//! Untrusted (ADR 0016): a hypervisor answers `CPUID` with whatever it likes, so the bytes are
//! checked here and the name still goes through `escape` wherever it is shown.
//!
//! The 48 bytes are cut at the first NUL. AMD pads on the right, older Intel parts on the left
//! (the string is right-aligned); both are trimmed. Core 2 and older Xeon strings also pad
//! inside, before the model number (`Intel(R) Core(TM)2 Duo CPU     E8400  @ 3.00GHz`); every
//! run of inner spaces becomes one, so the name reads as one line on the System page. Nothing
//! left after trimming (all NULs or all spaces) is no name, like a processor without the brand
//! leaves. Only printable ASCII (`0x20..=0x7E`) is accepted: a tab, a control character or a
//! byte above `0x7E` before the first NUL refuses the whole string, never a cleaned-up guess.

/// The brand string holds a byte outside printable ASCII before its first NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a byte outside printable ASCII")]
pub struct Unprintable;

/// The name in `raw`: `Ok(None)` when nothing is left after trimming, [`Unprintable`] when a
/// byte before the first NUL is outside printable ASCII.
pub fn parse(raw: &[u8; 48]) -> Result<Option<String>, Unprintable> {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    let text = raw.get(..end).unwrap_or_default();
    if !text.iter().all(|b| (0x20..=0x7E).contains(b)) {
        return Err(Unprintable);
    }
    // Printable ASCII is valid UTF-8.
    let text = std::str::from_utf8(text).map_err(|_| Unprintable)?;
    let name = text
        .split(' ')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>();
    Ok((!name.is_empty()).then(|| name.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::{Unprintable, parse};
    use crate::sys::fake::RYZEN_5950X_BRAND;

    /// `text` in 48 bytes, the rest NUL.
    fn raw(text: &[u8]) -> [u8; 48] {
        let mut r = [0u8; 48];
        r[..text.len()].copy_from_slice(text);
        r
    }

    #[test]
    fn amd_right_padding_is_trimmed() {
        assert_eq!(
            parse(&RYZEN_5950X_BRAND).unwrap().as_deref(),
            Some("AMD Ryzen 9 5950X 16-Core Processor")
        );
    }

    #[test]
    fn intel_left_padding_is_trimmed() {
        // The Pentium 4 era: right-aligned in the 47 bytes before the NUL.
        let mut r = [b' '; 48];
        let name = b"Intel(R) Pentium(R) 4 CPU 3.00GHz";
        r[47 - name.len()..47].copy_from_slice(name);
        r[47] = 0;
        assert_eq!(
            parse(&r).unwrap().as_deref(),
            Some("Intel(R) Pentium(R) 4 CPU 3.00GHz")
        );
    }

    #[test]
    fn inner_runs_of_spaces_become_one() {
        assert_eq!(
            parse(&raw(b"Intel(R) Core(TM)2 Duo CPU     E8400  @ 3.00GHz"))
                .unwrap()
                .as_deref(),
            Some("Intel(R) Core(TM)2 Duo CPU E8400 @ 3.00GHz")
        );
        assert_eq!(
            parse(&raw(b"Intel(R) Xeon(R) CPU           E5520  @ 2.27GHz"))
                .unwrap()
                .as_deref(),
            Some("Intel(R) Xeon(R) CPU E5520 @ 2.27GHz")
        );
    }

    #[test]
    fn the_name_ends_at_the_first_nul() {
        // A NUL inside: whatever follows is not part of the name, even unprintable bytes.
        let mut r = raw(b"AMD Athlon(tm) 64 Processor 3200+");
        r[10] = 0;
        r[20] = 0x1B;
        r[30] = 0xFF;
        assert_eq!(parse(&r).unwrap().as_deref(), Some("AMD Athlon"));
        // NULs only at the end.
        assert_eq!(
            parse(&raw(b"Intel(R) Core(TM) i5-6600 CPU @ 3.30GHz"))
                .unwrap()
                .as_deref(),
            Some("Intel(R) Core(TM) i5-6600 CPU @ 3.30GHz")
        );
    }

    #[test]
    fn all_48_bytes_without_a_nul_are_the_name() {
        let r = *b"Synthetic CPU 0123456789 abcdefghijklmnopqrstuvw";
        assert_eq!(
            parse(&r).unwrap().as_deref(),
            Some("Synthetic CPU 0123456789 abcdefghijklmnopqrstuvw")
        );
        assert_eq!(parse(&[b'x'; 48]).unwrap().map(|s| s.len()), Some(48));
    }

    #[test]
    fn nothing_but_spaces_or_nuls_is_no_name() {
        assert_eq!(parse(&[0; 48]), Ok(None));
        assert_eq!(parse(&[b' '; 48]), Ok(None));
        assert_eq!(parse(&raw(b"      ")), Ok(None));
        // A NUL first hides a name after it, printable or not.
        let mut r = raw(b" AMD Ryzen\x1b");
        r[0] = 0;
        assert_eq!(parse(&r), Ok(None));
    }

    #[test]
    fn a_byte_outside_printable_ascii_is_refused() {
        for bad in [
            &b"AMD Ryzen\t9"[..],
            b"AMD Ryzen\x1b[2J",
            b"AMD Ryzen\x7f",
            b"AMD Ryzen\r\n",
            b"AMD Ryzen \xc3\xa9",
            b"AMD Ryzen \xe2\x80\xae9",
            b"\x80",
        ] {
            assert_eq!(parse(&raw(bad)), Err(Unprintable), "{bad:?}");
        }
    }

    #[test]
    fn every_printable_byte_is_kept() {
        let name = parse(&raw(b"~!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}"))
            .unwrap()
            .unwrap();
        assert_eq!(name, "~!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}");
    }
}
