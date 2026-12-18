//! Check both the editor matcher and the full set of enabled classifiers.
use rgs_core::{Config, Selection, analyze};

#[test]
fn preset_positives_and_near_misses() {
    let rules: Vec<_> = Config::embedded()
        .unwrap()
        .compile_rules()
        .into_iter()
        .map(|r| Selection::new(r, true))
        .collect();
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "URL",
            &[
                "http://localhost",
                "ftps://user:p%40ss@example.org:65535/dir",
                "wss://[2001:db8::1]:443/",
                "https://例子.中国/пример?q=1#item",
                "http://255.0.1.0",
            ],
            &[
                "https:///x",
                "https://.org",
                "https://-bad.com",
                "http://999.1.1.1",
                "ftp://x:65536",
                "ws://[1:2:3]",
                "http://host/has spaces",
            ],
        ),
        (
            "IPv4",
            &["0.0.0.0", "255.255.255.255"],
            &[
                "00.1.2.3",
                "10.20.30.256",
                "10.20.30.40:80",
                "10.20.30.40/8",
            ],
        ),
        (
            "IPv6",
            &["::", "::ffff:192.0.2.1", "FE80::1234"],
            &["fe80::a%2", "[::1]", "1:2:3:4:5:6:7", "1:::4"],
        ),
        (
            "Email",
            &[
                "alice+tag@sub.example.net",
                "o'hara@example.com",
                "Иван.Петров@пример.рф",
                "x@xn--e1afmkfd.xn--p1ai",
            ],
            &[
                ".a@host.org",
                "a..b@host.org",
                "a.@host.org",
                "x@foo..com",
                "a@-example.com",
                "a@x-.org",
                "a@x.123",
                "foo @bar.com",
                "a@x.com.",
            ],
        ),
        (
            "Windows Path",
            &[
                r"C:\",
                "c:/dir/file.txt",
                r"D:\Program Files\приложение.exe",
                r"\\server\share$",
                r"\\?\C:\temp\file",
                r"\\?\UNC\server\share\file",
            ],
            &[
                r"C:foo",
                r"C:\a|b",
                r"C:\?.exe",
                r"\\host",
                r"\\host\",
                r"\\host\share\bad*name",
                "C:/tmp/file:bad",
            ],
        ),
        (
            "Linux Path",
            &[
                "/",
                "/etc/passwd",
                "/tmp/a b.txt",
                "/opt/.config/",
                "/tmp/a@example.org",
            ],
            &["//host/share", "./file", "~/file", "relative/file"],
        ),
        (
            "Process",
            &["APP.EXE", "Screen Saver.scr", "программа.exe"],
            &[
                ".exe",
                "..exe",
                "a.exe.txt",
                "*bad.exe",
                "a/b.exe",
                "abc.dll",
            ],
        ),
        (
            "Filename",
            &[
                "report.PDF",
                "table.xlsx",
                "invoice.docx",
                "example.tar.gz",
                "lib.so.1.2",
                "a.exe.txt",
                "скрипт.ps1",
            ],
            &[
                ".dll",
                "abc.exe",
                "a.jpg.org",
                r"c:\tool.zip",
                "?.dll",
                "name.org",
            ],
        ),
        (
            "Domain",
            &[
                "example.ai",
                "a.b.co.uk.",
                "bücher.de",
                "例子.中国",
                "ПРИМЕР.РФ",
                "xn--e1afmkfd.xn--p1ai",
            ],
            &[
                "a..org",
                "-x.org",
                "x-.org",
                "a_b.org",
                "a.com:80",
                "foo.exe",
                "example.pdf",
                "a@b.org",
            ],
        ),
    ];
    for &(name, yes, no) in cases {
        let r = &rules
            .iter()
            .find(|r| r.compiled.rule().name == name)
            .unwrap()
            .compiled;
        for &sample in yes {
            assert_eq!(r.test(sample), Ok(true), "{name}: {sample}");
            let result = analyze(sample, &rules, || false).unwrap();
            let names = result
                .values()
                .filter(|(_, v)| !v.is_empty())
                .map(|(r, _)| r.name.as_str())
                .collect::<Vec<_>>();
            assert!(names.contains(&name), "{sample}: {names:?}");
            if name != "URL" {
                assert_eq!(names, [name], "{sample}");
            }
            assert_eq!(
                r.test(&format!("{sample}\n")),
                Ok(false),
                "{name}: trailing LF"
            );
        }
        for &sample in no {
            assert_eq!(r.test(sample), Ok(false), "{name}: {sample}");
        }
    }
}

#[test]
fn ipv6_compression_positions_agree_with_standard_parser_in_urls_and_alone() {
    let rules = Config::embedded().unwrap().compile_rules();
    for left in 0..=9 {
        for right in 0..=9 {
            for dotted in [false, true] {
                let a = vec!["db8"; left].join(":");
                let mut b = vec!["a"; right];
                if dotted {
                    b.push("192.0.2.1");
                }
                let addr = format!("{a}::{}", b.join(":"));
                let expected = Ok(addr.parse::<std::net::Ipv6Addr>().is_ok());
                assert_eq!(rules[2].test(&addr), expected, "{addr}");
                assert_eq!(
                    rules[0].test(&format!("https://[{addr}]/")),
                    expected,
                    "{addr}"
                );
            }
        }
    }
}

#[test]
fn length_limits_hashes_and_raw() {
    let rules = Config::embedded().unwrap().compile_rules();
    for (r, len) in rules[3..6].iter().zip([64, 40, 32]) {
        for n in [len - 1, len, len + 1] {
            assert_eq!(r.test(&"F".repeat(n)), Ok(n == len));
        }
        assert_eq!(r.test(&format!("{}g", "0".repeat(len - 1))), Ok(false));
    }
    assert_eq!(
        rules[6].test(&format!("{}@example.org", "a".repeat(65))),
        Ok(false)
    );
    for len in [63, 64] {
        let host = format!("{}.org", "a".repeat(len));
        assert_eq!(rules[11].test(&host), Ok(len == 63));
        assert_eq!(rules[0].test(&format!("https://{host}")), Ok(len == 63));
    }
    let long = format!("{}org", "ab.".repeat(90));
    assert_eq!(rules[11].test(&long), Ok(false));
    assert!(!rules[12].rule().enabled);
    assert_eq!(rules[12].test("anything at all"), Ok(true));
}
