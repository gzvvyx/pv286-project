use std::io::BufRead;
use std::str::FromStr;

use crate::commands::args::{DeriveKeyArgs, InputSource};
use crate::error::Bip380Error;
use crate::utils::hex_to_bytes;

use bip32::{ChildNumber, DerivationPath, ExtendedKey, Prefix, XPrv, XPub};

pub fn handle_derive_key(args: DeriveKeyArgs) -> Result<(), Bip380Error> {
    match args.input {
        InputSource::Stdin => {
            let stdin = std::io::stdin();
            let mut handle = stdin.lock();

            loop {
                let mut value = String::new();
                let bytes_read = handle.read_line(&mut value)?;
                if bytes_read == 0 {
                    break; // EOF
                }
                value = value.trim().to_string();
                if value.is_empty() {
                    continue; // Ignore empty lines
                }
                let (xpub, xprv) = derive_keys_from(&value, &args.path)?;
                print_xpub_xprv_keys(&xpub, xprv.as_ref());
            }
        }
        InputSource::Cli(value) => {
            let (xpub, xprv) = derive_keys_from(&value, &args.path)?;
            print_xpub_xprv_keys(&xpub, xprv.as_ref());
        }
    };

    Ok(())
}

fn format_xpub_xprv_keys(xpub: &XPub, xprv: Option<&XPrv>) -> String {
    format!(
        "{}:{}",
        xpub.to_string(Prefix::XPUB).as_str(),
        xprv.map_or("".to_string(), |x| x
            .to_string(Prefix::XPRV)
            .as_str()
            .to_string())
    )
}

fn print_xpub_xprv_keys(xpub: &XPub, xprv: Option<&XPrv>) {
    println!("{}", format_xpub_xprv_keys(xpub, xprv));
}

fn derive_xprv_from_path(mut xprv: XPrv, path: &str) -> Result<XPrv, Bip380Error> {
    for child_num in parse_derivation_path(path)? {
        xprv = xprv.derive_child(child_num)?;
    }
    Ok(xprv)
}

fn derive_xpub_from_path(mut xpub: XPub, path: &str) -> Result<XPub, Bip380Error> {
    for child_num in parse_derivation_path(path)? {
        xpub = xpub.derive_child(child_num)?;
    }
    Ok(xpub)
}

fn parse_derivation_path(path: &str) -> Result<Vec<ChildNumber>, Bip380Error> {
    path.split('/')
        .skip(1) // Skip empty first element from leading '/'
        .map(ChildNumber::from_str)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn derive_keys_from(
    input: &str,
    path: &Option<String>,
) -> Result<(XPub, Option<XPrv>), Bip380Error> {
    match ExtendedKey::from_str(input) {
        Ok(extended_key) => {
            if extended_key.prefix.is_private() {
                let xprv = if let Some(p) = path {
                    derive_xprv_from_path(XPrv::try_from(extended_key)?, p)?
                } else {
                    XPrv::try_from(extended_key)?
                };
                let xpub = xprv.public_key();
                Ok((xpub, Some(xprv)))
            } else if extended_key.prefix.is_public() {
                let xpub = if let Some(p) = path {
                    derive_xpub_from_path(XPub::try_from(extended_key)?, p)?
                } else {
                    XPub::try_from(extended_key)?
                };
                Ok((xpub, None))
            } else {
                return Err(Bip380Error::InvalidInput(
                    "Invalid key type: neither xpub nor xprv".to_string(),
                ));
            }
        }
        // If the input is not a valid xpub/xprv, try to derive from seed
        Err(_) => {
            let derivation_path = if let Some(p) = path {
                DerivationPath::from_str(&format!("m{}", p))?
            } else {
                DerivationPath::default()
            };
            let xprv = XPrv::derive_from_path(hex_to_bytes(input)?, &derivation_path)?;
            let xpub = xprv.public_key();
            Ok((xpub, Some(xprv)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_good_derive_keys_from(input: (&str, Option<String>), expected: &str) -> bool {
        let (xpub, xprv) = derive_keys_from(input.0, &input.1).unwrap();
        format_xpub_xprv_keys(&xpub, xprv.as_ref()) == expected
    }

    fn test_bad_derive_keys_from(input: (&str, Option<String>)) -> bool {
        derive_keys_from(input.0, &input.1).is_err()
    }

    macro_rules! good_tests {
        ($($name:ident: $input:expr => $expected:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_good_derive_keys_from($input, $expected));
                }
            )*
        };
    }

    macro_rules! bad_tests {
        ($($name:ident: $input:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_bad_derive_keys_from($input));
                }
            )*
        };
    }

    good_tests! {
        test_seed_no_path_1: ("000102030405060708090a0b0c0d0e0f", None) =>
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",

        test_seed_no_path_2: ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", None) =>
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB:xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",

        test_xpub_path_derivation_1: ("xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5", Some("/2/1000000000".to_string())) =>
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy:",

        test_xprv_path_derivation_1: ("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs", Some("/2h/2/1000000000".to_string())) =>
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy:xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",

        test_xprv_path_derivation_2: ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", Some("/0".to_string())) =>
            "xpub68Gmy5EVb2BdFbj2LpWrk1M7obNuaPTpT5oh9QCCo5sRfqSHVYWex97WpDZzszdzHzxXDAzPLVSwybe4uPYkSk4G3gnrPqqkV9RyNzAcNJ1:xprv9uHRZZhbkedL37eZEnyrNsQPFZYRAvjy5rt6M1nbEkLSo378x1CQQLo2xxBvREwiK6kqf7GRNvsNEchwibzXaV6i5GcsgyjBeRguXhKsi4R",

        test_xprv_path_derivation_3: ("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs", Some("/2h".to_string())) =>
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5:xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",

        test_xprv_path_derivation_4: ("xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM", Some("/2".to_string())) =>
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV:xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",

        test_xprv_path_derivation_5: ("xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334", Some("/1000000000".to_string())) =>
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy:xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",

        test_xprv_path_derivation_6: ("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs", Some("/2h/2/1000000000".to_string())) =>
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy:xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",

        test_xprv_path_derivation_7: ("xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM", Some("/2/1000000000".to_string())) =>
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy:xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",


    }

    bad_tests! {
        test_invalid_hex: ("not_a_hex_string", None),
        test_invalid_key_length: ("000102", None),
        test_invalid_path_format: ("000102030405060708090a0b0c0d0e0f", Some("invalid/path".to_string())),
        test_invalid_xpub: ("xpub_not", None),
        test_path_without_key: ("", Some("0/1".to_string())),
        test_malformed_path: ("000102030405060708090a0b0c0d0e0f", Some("m/0'/bad/5".to_string())),
        test_non_ascii_input: ("こんにちは世界", None)
    }

    #[test]
    fn test_debug() {
        // let seed = hex_to_bytes("000102030405060708090a0b0c0d0e0f").unwrap();
        // let xprv_m =
        //     XPrv::derive_from_path(&seed, &DerivationPath::from_str("m").unwrap()).unwrap();
        // let xprv_m_0_stepped = xprv_m
        //     .derive_child(ChildNumber::new(0, false).unwrap())
        //     .unwrap();

        // let xprv_m_0 =
        //     XPrv::derive_from_path(&seed, &DerivationPath::from_str("m/0").unwrap()).unwrap();

        // assert_eq!(xprv_m_0_stepped, xprv_m_0);

        // println!(
        //     "{}:{}",
        //     xprv_m_0.public_key().to_string(Prefix::XPUB).as_str(),
        //     xprv_m_0.to_string(Prefix::XPRV).as_str()
        // );

        fn format_xprv(xprv: &XPrv) -> String {
            format!("{}", xprv.to_string(Prefix::XPRV).as_str())
        }

        let xprv_orig = XPrv::from_str("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs").unwrap();
        let path = "/2h/2/1000000000";
        let child_nums = parse_derivation_path(path).unwrap();
        println!("Child numbers: {:?}", child_nums);

        let mut xprv = xprv_orig.clone();
        println!("Original xprv: {:?}", format_xprv(&xprv));
        for child in child_nums {
            println!("Child: {:?}", child);
            xprv = xprv.derive_child(child).unwrap();
            println!("Derived xprv: {:?}", format_xprv(&xprv));
            print_xpub_xprv_keys(&xprv.public_key(), Some(&xprv));
        }
    }
}
