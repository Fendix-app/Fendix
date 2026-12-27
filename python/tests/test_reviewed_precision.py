"""Paired examples for ambiguous Python calls in application code."""

from pathlib import Path

import pytest
from analyzers.ast_analyzer import ASTAnalyzer


def analyze(tmp_path: Path, source: str) -> set[str]:
    (tmp_path / "example.py").write_text(source, encoding="utf-8")
    findings: list[dict] = []
    ASTAnalyzer(str(tmp_path)).run(findings.append)
    return {f["id"] for f in findings}


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("schedule.generate(data, days=5)", False),
        ("oauth.complete(data, code, error, now)", False),
        ("Bundle.complete(data)", False),
        ("adapter.complete(data)", True),
        ("ChatClient.complete(data, options)", True),
        ('Service.complete(f"Answer: {data}")', True),
        ("model.generate(data)", True),
        ("gateway.complete(AiRequest(data))", True),
        ("service.generate(prompt=data)", True),
        ("adapter.complete(messages=data)", True),
        ("adapter.complete(prompt)", True),
        ("client.chat.completions.create(messages=data)", True),
    ],
)
def test_ambiguous_method_names(tmp_path, call, expected):
    src = (
        "from flask import request\n"
        "def handle():\n"
        "    data = request.args.get('query')\n"
        "    prompt = data\n"
        f"    return {call}\n"
    )
    assert ("SEC-PY_LLM_PROMPT_INJECTION" in analyze(tmp_path, src)) == expected


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("processor.complete(ai.AiRequest(rows))", True),
        ("gateway.complete(ai.AiRequest(rows))", True),
        ("Bundle.complete(rows)", False),
        ("schedule.generate(rows, days=7)", False),
    ],
)
def test_stored_content_reaching_a_model(tmp_path, call, expected):
    src = (
        "def reply(db):\n"
        "    rows = db.execute(sql).mappings().all()\n"
        f"    return {call}\n"
    )
    assert ("SEC-PY_LLM_PROMPT_INJECTION" in analyze(tmp_path, src)) == expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ('f"{settings.RETURN_URL}?{urlencode(data)}"', False),
        ('f"{settings.RETURN_URL}{data}"', True),
        ('f"{data}?{urlencode(data)}"', True),
        ('f"{settings.RETURN_URL}?{data}"', True),
    ],
)
def test_only_query_parameters_vary(tmp_path, target, expected):
    src = (
        "from django.conf import settings\n"
        "from urllib.parse import urlencode\n"
        "from django.shortcuts import redirect\n"
        f"def handle(data):\n    return redirect({target})\n"
    )
    assert ("SEC-PY_OPEN_REDIRECT" in analyze(tmp_path, src)) == expected


@pytest.mark.parametrize("name", ["", "settings", "urlencode"])
def test_django_location_requires_unshadowed_imports(tmp_path, name):
    src = (
        "from django.conf import settings\n"
        "from django.http import HttpResponse\n"
        "from urllib.parse import urlencode\n"
        f"def callback(data, {name}):\n"
        "    response = HttpResponse(status=302)\n"
        '    response["Location"] = f"{settings.RETURN_URL}?{urlencode(data)}"\n'
        "    return response\n"
    )
    assert ("SEC-PY_OPEN_REDIRECT" in analyze(tmp_path, src)) == bool(name)


@pytest.mark.parametrize("table", ["Item._meta.db_table", "request.GET['name']"])
def test_migration_sql(tmp_path, table):
    src = f"""
from django.db import migrations
def migrate(apps, schema_editor):
    Item = apps.get_model('catalog', 'Item')
    table = schema_editor.quote_name({table})
    schema_editor.execute(f'LOCK TABLE {{table}}')
"""
    assert ("SEC-PY_SQL_INJECTION" in analyze(tmp_path, src)) == table.startswith(
        "request"
    )


@pytest.mark.parametrize(
    "change",
    [
        "if condition: table = value",
        "Item = other",
        "schema_editor = other",
    ],
)
def test_ambiguous_migration_binding(tmp_path, change):
    src = f"""
from django.db import migrations
def migrate(apps, schema_editor):
    Item = apps.get_model('catalog', 'Item')
    table = schema_editor.quote_name(Item._meta.db_table)
    {change}
    schema_editor.execute(f'LOCK TABLE {{table}}')
"""
    assert "SEC-PY_SQL_INJECTION" in analyze(tmp_path, src)


@pytest.mark.parametrize(
    "change", ["", "queries['more'] = incoming", "other = queries"]
)
def test_static_query_inventory(tmp_path, change):
    src = f"""
def inventory(cur, incoming):
    queries = {{'total': 'SELECT COUNT(*) FROM inventory'}}
    {change}
    for name, sql in queries.items():
        cur.execute(sql)
"""
    assert ("SEC-PY_SQL_INJECTION" in analyze(tmp_path, src)) == bool(change)


def test_query_outside_loop_may_be_a_parameter(tmp_path):
    src = """
def inventory(cur, sql):
    queries = {}
    for name, sql in queries.items():
        pass
    cur.execute(sql)
"""
    assert "SEC-PY_SQL_INJECTION" in analyze(tmp_path, src)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ('f"https://example.invalid/v1/{path}"', False),
        ('url="https://example.invalid/" + path', False),
        ('"https://example.invalid" + path', True),
        ("URL", True),
        ("path.url", True),
        ('f"https://{path}/v1"', True),
        ("path", True),
    ],
)
def test_fixed_request_destination(tmp_path, url, expected):
    src = (
        "from urllib.request import Request, urlopen\n"
        f"def read(path):\n    return urlopen(Request({url}))\n"
    )
    assert ("SEC-PY_SSRF" in analyze(tmp_path, src)) == expected
