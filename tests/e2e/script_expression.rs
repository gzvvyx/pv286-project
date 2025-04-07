#[cfg(test)]
mod tests {
    use crate::e2e::helpers::{
        assert_exact_output, assert_failure, assert_success, invalid_key_expression_strategy, run,
        valid_key_expression_strategy,
    };
    use proptest::prelude::{any, prop, prop_oneof, Just, Strategy};
    use proptest::proptest;
    use proptest::string::string_regex;

    const SCRIPT_EXPRESSION_CMD: &str = "script-expression";

    const VALID_VERIFY_EXPRESSIONS: &[&str] = &[
        "raw(deadbeef)#89f8spxm",
        "raw( deadbeef )#985dv2zl",
        "raw(DEADBEEF)#49w2hhz7",
        "raw(DEAD BEEF)#qqn7ll2h",
        "raw(DEA D BEEF)#egs9fwsr",
    ];

    const VALID_NO_CHECKSUM: &[&str] = &[
        "pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "pkh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "raw(1234abcd)",
        "multi(1,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
        "multi(1,L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
        "raw(a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87)",
        "sh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
        "multi(1,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "sh(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "sh(pkh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "multi(1,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "sh(multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "  sh(   pk(     0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600  )   )   ",
    ];

    const INVALID_SYNTAX_EXPRESSIONS: &[&str] = &[
        "raw(/* comment */ deadbeef)",
        "pk(0260b2003c38%20)",
        "sh(\u{00A0}pk(0260b2...))",
        "sh(multi(16,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0362a74e399c39ed5593852a30147f2959b56bb827dfa3e60e464b02ccf87dc5e8,0261345b53de74a4d721ef877c255429961b7e43714171ac06168d7e08c542a8b8,02da72e8b46901a65d4374fe6315538d8f368557dda3a1dcf9ea903f3afe7314c8,0318c82dd0b53fd3a932d16e0ba9e278fcc937c582d5781be626ff16e201f72286,0297ccef1ef99f9d73dec9ad37476ddb232f1238aff877af19e72ba04493361009,02e502cfd5c3f972fe9a3e2a18827820638f96b6f347e54d63deb839011fd5765d,03e687710f0e3ebe81c1037074da939d409c0025f17eb86adb9427d28f0f7ae0e9,02c04d3a5274952acdbc76987f3184b346a483d43be40874624b29e3692c1df5af,02ed06e0f418b5b43a7ec01d1d7d27290fa15f75771cb69b642a51471c29c84acd,036d46073cbb9ffee90473f3da429abc8de7f8751199da44485682a989a4bebb24,02f5d1ff7c9029a80a4e36b9a5497027ef7f3e73384a4a94fbfe7c4e9164eec8bc,02e41deffd1b7cce11cde209a781adcffdabd1b91c0ba0375857a2bfd9302419f3,02d76625f7956a7fc505ab02556c23ee72d832f1bac391bcd2d3abce5710a13d06,0399eb0a5487515802dc14544cf10b3666623762fbed2ec38a3975716e2c29c232))",
        "spk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "pkabcdef",
        "pk(abcdef",
        "",
        "pk()",
        "raw(zzzz)",
        "multi(2)",
        "multi()",
        "multi(3,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(3,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "multi(1,!!nothex!!)",
        "sh(pz(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "sh(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "raw()",
        "pk( )",
        "pkh()",
        "sh()",
        "multi()",
        "multi(1,raw(beef))",
        "raw(asdf)",
        "multi(1,pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pk(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "multi(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pkh(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pk(pkh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "multi(multi(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pkh(phk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "raw(raw(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pkh(raw(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pk(phk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "pk(sh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        "sh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "sh(abdef123)",
        "sh(raw(beef))",
        "sh(sh(raw(beef)))",
        "p h k(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        "sh(p h k(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        " s h (phk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
    ];

    const INVALID_VERIFY_EXPRESSIONS: &[&str] = &[
        "raw(deadbeef)",                 // no checksum
        "raw(deadbeef)#wrongone",        // bad checksum
        "multi(2,abcdef,123456)#badbad", // invalid keys & bad checksum
        "sh(sh(raw(abc)))#fakeone",      // invalid nesting & bad checksum
        "raw(deadbeef)####",
    ];

    const VALID_COMPUTE_EXPRESSIONS: &[(&str, &str)] = &[
        (
            "raw(deadbeef)#xxx",
            "raw(deadbeef)#89f8spxm"
        ),
        (
            "raw(deadbeef)#sh(sh(sh(sh)))))))))))))))",
            "raw(deadbeef)#89f8spxm"
        ),
        (
            "raw(deadbeef)#####",
            "raw(deadbeef)#89f8spxm"
        ),
        (
            "raw(deadbeef)#raw(deadbeef)#xxx",
            "raw(deadbeef)#89f8spxm"
        ),
        (
            "pkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)",
            "pkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)#vm4xc4ed"
        ),
        (
            "pkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)#vm4xc4ed",
            "pkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)#vm4xc4ed"
        ),
        (
            "pkh(   xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)",
            "pkh(   xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)#ujpe9npc"
        ),
        (
            "multi(2, xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8, xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB)#wrong",
            "multi(2, xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8, xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB)#5jlj4shz"
        ),
    ];

    fn valid_script_expression_strategy() -> impl Strategy<Value = String> {
        let key = valid_key_expression_strategy().boxed();

        let multi = prop::collection::vec(key.clone(), 2..5).prop_flat_map(|keys| {
            let k = 1 + (keys.len() / 2);
            let inner = format!("multi({}, {})", k, keys.join(", "));
            Just(inner)
        });

        prop_oneof![
            key.clone().prop_map(|k| format!("pk({})", k)),
            key.clone().prop_map(|k| format!("pkh({})", k)),
            key.clone().prop_map(|k| format!("sh(pk({}))", k)),
            key.clone().prop_map(|k| format!("sh(pkh({}))", k)),
            multi.clone().prop_map(|m| m),
            multi.prop_map(|m| format!("sh({})", m)),
            prop::collection::vec(any::<u8>(), 2..32)
                .prop_map(|bytes| format!("raw({})", hex::encode(bytes))),
        ]
    }

    fn invalid_script_expression_strategy() -> impl Strategy<Value = String> {
        let bad_key = invalid_key_expression_strategy().boxed();

        prop_oneof![
            bad_key.clone().prop_map(|k| format!("pk({})", k)),
            Just("sh(raw())".to_string()),
            Just("sh(sh(pk(abc)))".to_string()),
            Just("pkh()".to_string()),
            Just("multi(2,)".to_string()),
            Just("multi(0, abc)".to_string()),
            Just("multi(abc, def)".to_string()),
        ]
    }

    #[test]
    fn prop_valid_script_expressions_compute_checksum() {
        proptest!(|(expr in valid_script_expression_strategy())| {
            let output = run(&["script-expression", "--compute-checksum", &expr], None);
            assert_success(&output);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains('#'), "Missing checksum in output: {}", stdout);
        });
    }

    // #[test]
    // fn prop_valid_script_expressions_verify_checksum() {
    //     proptest!(|(expr in valid_script_expression_strategy())| {
    //         let checksum = compute_checksum(expr.clone()).expect("Checksum failed");
    //         let full_expr = format!("{}#{}", expr, checksum);
    //         let output = run(&["script-expression", "--verify-checksum", &full_expr], None);
    //         assert_success(&output);
    //     });
    // }

    #[test]
    fn prop_invalid_script_expressions_should_fail() {
        proptest!(|(expr in invalid_script_expression_strategy())| {
            let output = run(&["script-expression", "--compute-checksum", &expr], None);
            assert_failure(&output);
        });
    }

    #[test]
    fn test_valid_verify_checksum() {
        for expr in VALID_VERIFY_EXPRESSIONS {
            let output = run(&[SCRIPT_EXPRESSION_CMD, "--verify-checksum", expr], None);
            assert_success(&output);
        }
    }

    #[test]
    fn test_invalid_verify_checksum() {
        for expr in INVALID_VERIFY_EXPRESSIONS {
            let output = run(&[SCRIPT_EXPRESSION_CMD, "--verify-checksum", expr], None);
            assert_failure(&output);
        }
    }

    #[test]
    fn test_valid_compute_checksum() {
        for (input, expected) in VALID_COMPUTE_EXPRESSIONS {
            let output = run(&[SCRIPT_EXPRESSION_CMD, "--compute-checksum", input], None);
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    #[test]
    fn test_invalid_combined_flags() {
        let output = run(
            &[
                SCRIPT_EXPRESSION_CMD,
                "--compute-checksum",
                "--verify-checksum",
                "raw(deadbeef)",
            ],
            None,
        );
        assert_failure(&output);
    }

    #[test]
    fn test_stdin_verify_checksum() {
        for expr in VALID_VERIFY_EXPRESSIONS {
            let output = run(
                &[SCRIPT_EXPRESSION_CMD, "--verify-checksum", "-"],
                Some(expr),
            );
            assert_success(&output);
        }
    }

    #[test]
    fn test_stdin_compute_checksum() {
        for (input, expected) in VALID_COMPUTE_EXPRESSIONS {
            let output = run(
                &[SCRIPT_EXPRESSION_CMD, "--compute-checksum", "-"],
                Some(input),
            );
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    #[test]
    fn test_stdin_invalid_checksum_missing_hash() {
        let output = run(
            &[SCRIPT_EXPRESSION_CMD, "--verify-checksum", "-"],
            Some("raw(deadbeef)"),
        );
        assert_failure(&output);
    }

    #[test]
    fn test_valid_expressions_for_checksum() {
        for expr in VALID_NO_CHECKSUM {
            let output = run(&["script-expression", "--compute-checksum", expr], None);
            assert_success(&output);
        }
    }

    #[test]
    fn test_invalid_expressions_for_checksum() {
        for expr in INVALID_SYNTAX_EXPRESSIONS {
            let output = run(&["script-expression", "--compute-checksum", expr], None);
            assert_failure(&output);
        }
    }

    #[test]
    fn test_valid_expressions_stdin() {
        for expr in VALID_NO_CHECKSUM {
            let output = run(
                &["script-expression", "--compute-checksum", "-"],
                Some(expr),
            );
            assert_success(&output);
        }
    }

    #[test]
    fn test_invalid_expressions_stdin() {
        for expr in INVALID_SYNTAX_EXPRESSIONS {
            let output = run(
                &["script-expression", "--compute-checksum", "-"],
                Some(expr),
            );
            assert_failure(&output);
        }
    }
}
