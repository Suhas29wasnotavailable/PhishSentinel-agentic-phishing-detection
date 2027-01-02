from phishsentinel import defang, extract_iocs, parse_input


def test_defang_urls_and_addresses():
    assert defang("http://a.example.com/x.php") == "hxxp://a[.]example[.]com/x.php"
    assert defang("https://192.0.2.10") == "hxxps://192[.]0[.]2[.]10"
    assert defang("user@example.com") == "user@example[.]com"


def test_extract_iocs_from_raw_email():
    raw = ("From: Example Support <help@example.com>\nTo: user@example.org\nSubject: Notice\n"
           "Reply-To: other@elsewhere.net\n\nOpen http://192.0.2.10/doc or http://192.0.2.10/doc again, "
           "or https://files.example.org/a")
    iocs = extract_iocs(parse_input(raw))
    assert iocs["urls"] == ["hxxp://192[.]0[.]2[.]10/doc", "hxxps://files[.]example[.]org/a"]
    assert iocs["ips"] == ["192[.]0[.]2[.]10"]
    assert iocs["senders"] == ["help@example[.]com", "other@elsewhere[.]net"]
    assert iocs["domains"] == ["example[.]org"]  # the IP is listed under "ips" only


def test_ip_hosts_are_listed_decoded_as_ips_and_not_as_domains():
    email = parse_input("From: a@example.org\nTo: b@example.org\nSubject: s\n\n"
                        "http://0xC0A80A05/x http://[2001:db8::1]/y http://10.0.0.1/z https://evil.example.net/a")
    iocs = extract_iocs(email, defanged=False)
    assert iocs["ips"] == ["192.168.10.5", "2001:db8::1", "10.0.0.1"]
    assert iocs["domains"] == ["example.net"]


def test_ipv6_addresses_are_defanged():
    assert defang("2001:db8::1") == "2001[:]db8[:][:]1"
    assert defang("http://[2001:db8::1]:8080/x") == "hxxp://[2001[:]db8[:][:]1]:8080/x"
    assert defang("http://example.com:8080/x") == "hxxp://example[.]com:8080/x"
