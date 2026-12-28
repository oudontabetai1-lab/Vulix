"""JSON は正確、CSV と text は欠落を明示する非実行 transfer。"""
from copy import deepcopy
import csv
import hashlib
import io
import json

import pytest

from wscan import payload_catalog as catalog
from tests.test_payload_catalog import current, entry, grouped


def test_json_exact_roundtrip_with_versions_sets_references_and_unicode():
    raw = grouped()
    raw["entries"].append(entry(version=2, literal="  symbol\n記号\t\"value\"  ",
                                conditions={"carrier": "json", "value_kind": "string", "transport": "httpx",
                                            "operation_id": "operation-one", "pointer": "/name"}))
    raw["entries"].append({k: v for k, v in entry(id="symbol-reference", secret_ref="symbol-ref").items()
                           if k != "literal"})
    raw["entries"].append({k: v for k, v in entry(id="symbol-source", source_ref={
        "source": "default", "revision": "fixture", "path": "config/symbols.yaml", "key": "xss",
        "ordinal": 1, "digest": "a" * 64}).items() if k != "literal"})
    raw["entries"][0]["contract_ref"] = None
    before = deepcopy(raw)
    exported = catalog.export_json(raw)
    preview = catalog.import_json(exported["text"])
    assert preview["valid"] is True
    assert preview["catalog"] == raw == before
    assert preview["digest"] == exported["digest"] == hashlib.sha256(exported["text"].encode()).hexdigest()
    assert catalog.export_json(preview["catalog"]) == exported
    assert "resolved" not in exported["text"]


@pytest.mark.parametrize("text,code", [
    ('{"schema_version":1,"schema_version":1}', "duplicate_key"),
    ('{"entries":[{"id":"a","id":"b"}]}', "duplicate_key"),
    ('{"schema_version":NaN}', "invalid_scalar"),
    ('{"schema_version":Infinity}', "invalid_scalar"),
    ('{"schema_version":-Infinity}', "invalid_scalar"),
    ('{"schema_version":', "invalid_json"),
    ('{}', "missing_field"),
    ("[]", "invalid_object"),
])
def test_json_rejects_ambiguous_or_invalid_input(text, code):
    preview = catalog.import_json(text)
    assert preview["valid"] is False
    assert preview["errors"][0]["code"] == code
    assert preview["errors"][0]["line"] >= 1
    assert preview["catalog"] == catalog.empty_catalog()


def test_preview_reports_missing_duplicate_identity_and_json_error_line():
    assert catalog.import_json("{}")["missing"] == 1
    assert catalog.import_json(json.dumps(current(entry(), entry())))["duplicates"] == 1
    assert catalog.import_json('{\n"schema_version":\n}')["errors"][0]["line"] == 3


def test_duplicate_values_with_distinct_ids_are_counted_without_deduplication():
    raw = current(entry(), entry(id="symbol-two"))
    for importer, exporter in [(catalog.import_json, catalog.export_json), (catalog.import_csv, catalog.export_csv)]:
        preview = importer(exporter(raw)["text"])
        assert preview["valid"] is True
        assert preview["count"] == 2
        assert preview["duplicates"] == 1
        assert preview["catalog"]["entries"] == raw["entries"]


def test_exact_current_byte_limit_roundtrips_and_one_more_byte_is_rejected():
    raw = current(*(entry(id=f"symbol-{i}", literal="") for i in range(250)))
    remaining = catalog.MAX_BYTES - len(catalog._bytes(raw))
    for item in raw["entries"]:
        size = min(remaining, catalog.MAX_VALUE_BYTES)
        item["literal"] = "s" * size
        remaining -= size
    assert remaining == 0
    assert len(catalog._bytes(raw)) == catalog.MAX_BYTES == 1_000_000
    exported = catalog.export_json(raw)
    assert exported["text"].encode("utf-8") == catalog._bytes(raw)
    preview = catalog.import_json(exported["text"])
    assert preview["valid"] is True
    assert preview["catalog"] == raw
    assert preview["digest"] == exported["digest"]
    over = deepcopy(raw)
    over["entries"][-1]["literal"] += "s"
    assert len(catalog._bytes(over)) == catalog.MAX_BYTES + 1
    with pytest.raises(catalog.CatalogError, match="^catalog_limit$"):
        catalog.validate(over)
    with pytest.raises(catalog.CatalogError, match="^catalog_limit$"):
        catalog.export_json(over)
    with pytest.raises(catalog.CatalogError, match="^catalog_limit$"):
        catalog.edit_entry(raw, "symbol-0", {"purpose": "symbol"})
    with pytest.raises(catalog.CatalogError, match="^catalog_limit$"):
        catalog.add_entry(raw, entry(id="extra"))
    assert catalog.import_json(catalog._bytes(over))["errors"] == [{"line": 1, "code": "import_limit"}]


def test_import_size_encoding_and_depth_limits():
    raw = catalog.export_json(current())["text"].encode()
    assert catalog.import_json(b"\xef\xbb\xbf" + raw)["valid"] is True
    assert catalog.import_json(b"\xff")["errors"] == [{"line": 1, "code": "invalid_encoding"}]
    assert catalog.import_json(b"a" * 1_000_001)["errors"] == [{"line": 1, "code": "import_limit"}]
    assert catalog.import_json("[" * 20 + "null" + "]" * 20)["errors"] == [{"line": 1, "code": "depth_limit"}]


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "  =", "\t", "\r", "\n", " \t+"])
def test_csv_formula_prefixes_every_dangerous_plain_cell(prefix):
    raw = current(entry(name=prefix + "symbol", purpose=prefix + "purpose"))
    exported = catalog.export_csv(raw)
    rows = list(csv.reader(io.StringIO(exported["text"], newline="")))
    assert rows[1][3] == "'" + prefix + "symbol"
    assert rows[1][7] == "'" + prefix + "purpose"
    assert exported["text"].startswith('"id","version","enabled"')
    preview = catalog.import_csv(exported["text"])
    assert preview["valid"] is True
    assert preview["catalog"]["entries"][0]["name"] == "'" + prefix + "symbol"
    assert exported["exact_roundtrip"] is False


def test_csv_embedded_quotes_newlines_and_json_cells_are_data():
    raw = current(entry(name='Symbol "one"\ncontinued', literal='=symbol,\n"two"',
                        tags=["symbol,one", 'symbol"two']))
    raw["entries"].append(entry(id="empty", literal=""))
    exported = catalog.export_csv(raw)
    preview = catalog.import_csv(exported["text"])
    assert preview["valid"] is True
    assert preview["catalog"] == raw
    # literal は JSON string cell なので表計算側でも引用符から始まる。
    rows = list(csv.reader(io.StringIO(exported["text"], newline="")))
    assert rows[1][11].startswith('"=')


def csv_text(rows):
    stream = io.StringIO(newline="")
    csv.writer(stream, quoting=csv.QUOTE_ALL).writerows(rows)
    return stream.getvalue()


def test_csv_rejects_duplicate_unknown_reordered_or_missing_columns():
    header = list(catalog.ENTRY_COLUMNS)
    for bad, code in [(header + ["id"], "duplicate_column"), (header + ["unknown"], "invalid_columns"),
                       (header[::-1], "invalid_columns"), (header[:-1], "invalid_columns")]:
        preview = catalog.import_csv(csv_text([bad]))
        assert preview["errors"] == [{"line": 1, "code": code}]
        assert preview["valid"] is False


@pytest.mark.parametrize("broken", ['"unterminated', 'symbol"stray', '"closed"junk'])
def test_csv_rejects_broken_quotes(broken):
    header = catalog.export_csv(catalog.empty_catalog())["text"]
    preview = catalog.import_csv(header + broken)
    assert preview["errors"][0]["code"] == "invalid_csv"
    assert preview["valid"] is False


def test_csv_duplicate_entries_and_invalid_rows_include_physical_line_numbers():
    text = catalog.export_csv(current(entry(name="Symbol\ncontinued")))["text"]
    rows = list(csv.reader(io.StringIO(text, newline="")))
    bad = list(rows[1])
    bad[1] = "true"
    preview = catalog.import_csv(csv_text([rows[0], rows[1], rows[1], bad]))
    assert preview["count"] == 1
    assert preview["duplicates"] == 1
    assert preview["errors"] == [{"line": 4, "code": "duplicate_entry"}, {"line": 6, "code": "invalid_integer"}]
    assert preview["valid"] is False
    short = catalog.import_csv(csv_text([rows[0], ["symbol"]]))
    assert short["errors"] == [{"line": 2, "code": "column_count"}]


def test_csv_missing_sets_is_explicit_and_secret_is_only_a_reference():
    raw = grouped()
    raw["entries"][0].pop("literal")
    raw["entries"][0]["secret_ref"] = "symbol-reference"
    exported = catalog.export_csv(raw)
    assert exported["missing"] == 2
    preview = catalog.import_csv(exported["text"])
    assert preview["catalog"]["entries"] == raw["entries"]
    assert preview["catalog"]["sets"] == []
    assert preview["catalog"]["active_selection"] == {}
    assert "symbol-reference" in exported["text"]


def test_text_preserves_spaces_duplicates_bom_and_blank_counts_as_disabled_drafts():
    preview = catalog.import_text("\ufeff  symbol  \r\n\r\nsymbol\nsymbol\n", check="xss", category="symbols")
    assert preview["valid"] is True
    assert (preview["count"], preview["blank"], preview["duplicates"]) == (3, 1, 1)
    assert [e["literal"] for e in preview["catalog"]["entries"]] == ["  symbol  ", "symbol", "symbol"]
    assert [e["id"] for e in preview["catalog"]["entries"]] == ["draft-1", "draft-3", "draft-4"]
    assert all(e["enabled"] is False for e in preview["catalog"]["entries"])
    assert all(e["conditions"] == {} and "contract_ref" not in e for e in preview["catalog"]["entries"])
    again = catalog.import_text("\ufeff  symbol  \r\n\r\nsymbol\nsymbol\n", check="xss", category="symbols")
    assert again["digest"] == preview["digest"]


def test_text_no_escape_expansion_no_unicode_line_splitting_and_bom_only_at_start():
    preview = catalog.import_text("symbol\\nvalue\nsymbol\u2028value\n\ufeffsymbol\n", check="xss", category="symbols")
    assert [e["literal"] for e in preview["catalog"]["entries"]] == ["symbol\\nvalue", "symbol\u2028value", "\ufeffsymbol"]


def test_text_limits_errors_and_explicit_check_category():
    preview = catalog.import_text("symbol\n" + "あ" * 1366 + "\n", check="xss", category="symbols")
    assert preview["count"] == 1
    assert preview["errors"] == [{"line": 2, "code": "value_limit"}]
    assert preview["valid"] is False
    assert catalog.import_text("symbol", check="", category="symbols")["errors"][0]["code"] == "invalid_id"
    many = catalog.import_text("symbol\n" * 1001, check="xss", category="symbols")
    assert many["count"] == 1000
    assert many["errors"] == [{"line": 1001, "code": "entry_limit"}]


def test_normalization_size_overflow_is_a_preview_error_in_csv_and_text():
    text = ("s" * 999 + "\n") * 1000
    assert len(text.encode()) == catalog.MAX_BYTES
    preview = catalog.import_text(text, check="xss", category="symbols")
    assert preview["valid"] is False
    assert preview["count"] == 1000
    assert preview["errors"] == [{"line": 1, "code": "catalog_limit"}]
    assert preview["catalog"] == catalog.empty_catalog()
    row = list(csv.reader(io.StringIO(catalog.export_csv(current(entry(literal="s" * 850)))["text"])))[1]
    rows = []
    for i in range(1000):
        item = list(row)
        item[0] = f"symbol-{i}"
        rows.append(item)
    csv_data = csv_text([catalog.ENTRY_COLUMNS, *rows])
    assert len(csv_data.encode()) < catalog.MAX_BYTES
    preview = catalog.import_csv(csv_data)
    assert preview["count"] == 1000
    assert preview["valid"] is False
    assert preview["errors"] == [{"line": 1, "code": "catalog_limit"}]


def test_text_export_omits_unsuitable_entries_without_splitting_and_counts_metadata():
    raw = grouped()
    raw["entries"].extend([entry(id="multiline", literal="symbol\nvalue"), entry(id="empty", literal=""),
                           {k: v for k, v in entry(id="reference", secret_ref="symbol-reference").items() if k != "literal"}])
    before = deepcopy(raw)
    exported = catalog.export_text(raw)
    assert exported["text"] == "symbol-one\nsymbol-two\n"
    assert exported["missing"] == 3
    assert exported["omitted_metadata"] == 5
    assert exported["omitted_sets"] == 2
    assert exported["exact_roundtrip"] is False
    assert raw == before


def test_each_transfer_import_uses_shared_validation(monkeypatch):
    raw = current()
    formats = [(catalog.import_json, catalog.export_json(raw)["text"], {}),
               (catalog.import_csv, catalog.export_csv(raw)["text"], {}),
               (catalog.import_text, "symbol", {"check": "xss", "category": "symbols"})]
    original = catalog.validate
    calls = []

    def recording(value):
        calls.append(deepcopy(value))
        return original(value)

    monkeypatch.setattr(catalog, "validate", recording)
    for importer, text, kwargs in formats:
        calls.clear()
        assert importer(text, **kwargs)["valid"] is True
        assert calls and calls[-1]["entries"]


@pytest.mark.parametrize("prefix", ["＝", "＋", "－", "＠", "　＝", "  ＋", " \t", " \r", " \n"])
def test_csv_wide_and_whitespace_prefixes_remain_on_import(prefix):
    exported = catalog.export_csv(current(entry(name=prefix + "symbol")))
    preview = catalog.import_csv(exported["text"])
    assert preview["catalog"]["entries"][0]["name"] == "'" + prefix + "symbol"


def test_csv_and_text_error_and_entry_budgets_stop_once():
    preview = catalog.import_text("s\n" * 500000, check="xss", category="symbols")
    assert preview["errors"] == [{"line": 1001, "code": "entry_limit"}]
    assert preview["catalog"] == catalog.empty_catalog()
    invalid = catalog.import_text(("s" * 4097 + "\n") * 110, check="xss", category="symbols")
    assert len(invalid["errors"]) == catalog.MAX_ERRORS + 1
    assert invalid["errors"][-1]["code"] == "entry_limit"
    header = catalog.export_csv(catalog.empty_catalog())["text"]
    invalid = catalog.import_csv(header + "s\n" * 5000)
    assert len(invalid["errors"]) == catalog.MAX_ERRORS + 1
    assert invalid["errors"][-1]["code"] == "entry_limit"
    assert invalid["catalog"] == catalog.empty_catalog()


@pytest.mark.parametrize("ending", ["\r", "\n", "\r\n"])
def test_csv_broken_quotes_use_physical_lines_for_all_endings(ending):
    header = catalog.export_csv(catalog.empty_catalog())["text"].rstrip("\r\n")
    preview = catalog.import_csv(header + ending + "s" + ending + 's"stray')
    assert preview["errors"] == [{"line": 3, "code": "invalid_csv"}]


def test_row_errors_never_offer_partial_catalog_and_extra_columns_are_not_missing():
    exported = catalog.export_csv(current())["text"]
    extra = catalog.import_csv(exported + "s," * len(catalog.ENTRY_COLUMNS) + "s\n")
    assert extra["count"] == 1
    assert extra["missing"] == 0
    assert extra["catalog"] == catalog.empty_catalog()
    text = catalog.import_text("symbol\n" + "s" * 4097, check="xss", category="symbols")
    assert text["count"] == 1
    assert text["catalog"] == catalog.empty_catalog()
