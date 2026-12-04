from pathlib import Path
import io
import json

from phishsentinel.__main__ import main


def run(capsys, argv, stdin=None, monkeypatch=None):
    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = main(argv)
    return code, capsys.readouterr().out


def test_ledger_lists_signals_by_weight(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("Please click here: http://192.0.2.10/page")
    code, out = run(capsys, [str(f)])
    assert code == 0
    lines = out.splitlines()
    assert lines[0].startswith("Rule-engine risk:")
    assert "raw_ip_link" in lines[1] and "call_to_action" in lines[2]


def test_json_output_from_stdin(capsys, monkeypatch):
    code, out = run(capsys, ["--json"], stdin="see https://www.amazon.com/orders", monkeypatch=monkeypatch)
    data = json.loads(out)
    assert code == 0 and data["urls"] == ["https://www.amazon.com/orders"]
    assert data["rule_logodds"] < 0


def test_no_signals_message(tmp_path, capsys):
    f = tmp_path / "plain.txt"
    f.write_text("lunch at noon?")
    assert "no deterministic signals" in run(capsys, [str(f)])[1]


def test_fail_above_sets_exit_code(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("Please click here: http://192.0.2.10/page")
    assert run(capsys, [str(f), "--fail-above", "0.5"])[0] == 2
    assert run(capsys, [str(f), "--fail-above", "0.99"])[0] == 0


def test_several_files_give_a_ranked_summary(tmp_path, capsys):
    risky, plain = tmp_path / "risky.txt", tmp_path / "plain.txt"
    risky.write_text("Please click here: http://192.0.2.10/page")
    plain.write_text("lunch at noon?")
    code, out = run(capsys, [str(plain), str(risky)])
    first, second = out.splitlines()
    assert code == 0
    assert first.endswith("risky.txt") and "raw_ip_link" in first
    assert second.endswith("plain.txt")
    code, out = run(capsys, [str(plain), str(risky), "--json", "--fail-above", "0.5"])
    assert code == 2
    assert [json.loads(line)["file"] for line in out.splitlines()] == [str(risky), str(plain)]


def test_iocs_flag_prints_defanged_indicators(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("Please click here: http://192.0.2.10/page")
    out = run(capsys, [str(f), "--iocs"])[1]
    assert "urls         hxxp://192[.]0[.]2[.]10/page" in out
    assert json.loads(run(capsys, [str(f), "--iocs", "--json"])[1])["ips"] == ["192[.]0[.]2[.]10"]


def test_ledger_names_the_mitre_techniques(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("Please click here: http://192.0.2.10/page")
    out = run(capsys, [str(f)])[1]
    assert "T1566.002 Phishing: Spearphishing Link" in out.splitlines()[-1]


def test_missing_file_has_its_own_exit_code(tmp_path, capsys):
    assert main([str(tmp_path / "missing.eml"), "--fail-above", "0.5"]) == 3
    assert "no such file" in capsys.readouterr().err


def test_trust_flag(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("see https://intranet.example.org/hr")
    out = run(capsys, [str(f), "--trust", "example.org", "--json"])[1]
    assert "links_to_known_brands_only" in out


def test_markdown_triage_note(tmp_path, capsys):
    f = tmp_path / "mail.txt"
    f.write_text("Please click here: http://192.0.2.10/page")
    out = run(capsys, [str(f), "--markdown"])[1]
    assert out.startswith("## Triage: ")
    assert "| +2.0 | URL | `raw_ip_link` |" in out
    assert "(https://attack.mitre.org/techniques/T1566/002/)" in out
    assert "- urls: `hxxp://192[.]0[.]2[.]10/page`" in out
    assert "http://192" not in out


def test_folders_are_expanded_to_their_mail_files(tmp_path, capsys):
    (tmp_path / "inbox" / "sub").mkdir(parents=True)
    (tmp_path / "inbox" / "a.eml").write_text("Please click here: http://192.0.2.10/page")
    (tmp_path / "inbox" / "sub" / "b.txt").write_text("lunch at noon?")
    (tmp_path / "inbox" / "notes.pdf").write_text("not mail")
    out = run(capsys, [str(tmp_path / "inbox")])[1].splitlines()
    assert [line.rsplit("/", 1)[-1] for line in out] == ["a.eml", "b.txt"]


def test_empty_folder_is_an_error_not_a_stdin_read(tmp_path, capsys):
    assert main([str(tmp_path)]) == 3
    assert "no mail files" in capsys.readouterr().err


def test_version_flag(capsys):
    import pytest
    from phishsentinel import __version__
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.strip() == f"phishsentinel {__version__}"
    assert __version__.count(".") >= 2 or __version__ == "0+unknown"


def test_markdown_note_without_signals(tmp_path, capsys):
    f = tmp_path / "plain.txt"
    f.write_text("lunch at noon?")
    assert "_No deterministic signals._" in run(capsys, [str(f), "--markdown"])[1]


def test_spotlight_prints_the_instruction_and_marked_body(capsys):
    from phishsentinel.__main__ import main
    path = str(Path(__file__).resolve().parents[1] / "examples" / "suspicious_prompt_injection.eml")
    assert main([path, "--spotlight"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert "untrusted data" in out[0]
    assert "ˆ" in out[2] and " " not in out[2]


def test_hidden_text_is_reported_in_json_and_text(capsys):
    from phishsentinel.__main__ import main
    path = str(Path(__file__).resolve().parents[1] / "examples" / "suspicious_prompt_injection.eml")
    main([path, "--json"])
    assert any("ignore all previous instructions" in t for t in json.loads(capsys.readouterr().out)["hidden_text"])
    main([path])
    assert "Hidden from the reader" in capsys.readouterr().out
