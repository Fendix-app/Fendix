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
    ("prompt", "expected"),
    [
        ('f"Summarize: {data}"', True),
        ('"Summarize: " + data', True),
        ('"Summarize: " + data + "."', True),
        ('data + " Summarize the text above."', True),
        ('"Summarize: %s" % data', True),
        ('"Summarize: {}".format(data)', True),
        ("TEMPLATE.format(data)", True),
        ("TEMPLATE % data", True),
        ("TEMPLATE + data", True),
        # No text is assembled, so nothing says this is a prompt.
        ("data", False),
        ("data + offset", False),
        ("data % 7", False),
        ("formatter.format(data)", False),
    ],
)
@pytest.mark.parametrize("through_local", [False, True])
def test_prompt_text_is_recognised_however_it_is_built(
    tmp_path, prompt, expected, through_local
):
    setup, arg = (f"    text = {prompt}\n", "text") if through_local else ("", prompt)
    src = (
        "from flask import request\n"
        "TEMPLATE = 'Summarize: {}'\n"
        "def handle(user, offset, formatter):\n"
        "    data = request.args.get('query')\n"
        f"{setup}"
        f"    return agent.complete({arg}, user)\n"
    )
    assert ("SEC-PY_LLM_PROMPT_INJECTION" in analyze(tmp_path, src)) == expected


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("pipeline.generate(data)", True),
        ("pipeline.generate(data, stream=True)", True),
        ("assistant.complete(data, stop=['x'])", True),
        ("generator.generate(data, max_new_tokens=100)", True),
        ("generator.generate(data, config, max_new_tokens=100)", True),
        ("engine.generate(data, max_completion_tokens=64)", True),
        ("engine.complete(data, top_k=40)", True),
        ("engine.generate(data, max_length=64)", True),
        ("engine.generate(data, **options)", True),
        ("engine.generate(data, config, max_completion_tokens=64)", True),
        ("engine.generate(data, config, max_output_tokens=64)", True),
        ("engine.generate(data, config, top_p=0.9)", True),
        ("engine.generate(data, config, do_sample=True)", True),
        # stream and stop are ordinary words: they do not hide a prompt, and
        # they do not turn a domain operation into one.
        ("Bundle.generate(data, stream=True)", False),
        ("schedule.generate(data, user, stop=5)", False),
        ("schedule.generate(data, days=5, stream=True)", False),
        ("schedule.generate(data, user, max_length=5)", False),
        ("schedule.generate(data, user, top_k=5)", False),
        ("schedule.generate(data, user, **options)", False),
        ("Bundle.generate(data, **options)", False),
    ],
)
def test_generation_options_do_not_hide_a_prompt(tmp_path, call, expected):
    src = (
        "from flask import request\n"
        "def handle(user, config, options):\n"
        "    data = request.args.get('query')\n"
        f"    return {call}\n"
    )
    assert ("SEC-PY_LLM_PROMPT_INJECTION" in analyze(tmp_path, src)) == expected


@pytest.mark.parametrize(
    ("setup", "call", "expected"),
    [
        # A model named in CamelCase, called directly or through a local.
        ("", "ChatOpenAI().generate(data, tools)", True),
        ("chain = LLMChain()", "chain.generate(data, tools)", True),
        ("engine = AsyncOpenAI()", "engine.complete(data, 100)", True),
        ("", "service.chatModel.generate(data, tools)", True),
        ("engine = OpenAIAdapter()", "engine.generate(data, tools)", True),
        # A class the file imports from a model library, whatever it is called.
        ("engine = Engine()", "engine.generate(data, tools)", True),
        # A module-level instance in capitals is not a class.
        ("", "BOT.complete(data)", True),
        ("", "GENERATOR.generate(data)", True),
        # Text joined around a literal is a prompt.
        ("text = '\\n'.join(['Answer the question', data])", "bot.complete(text, user)", True),
        # None of these says a model is involved.
        ("", "InvoiceBuilder.generate(data, user)", False),
        ("", "Bundle.complete(data)", False),
        ("", "REPORTS.generate(data, user)", False),
        ("engine = Renderer()", "engine.generate(data, tools)", False),
        ("text = separator.join([data, user])", "bot.complete(text, user)", False),
    ],
)
def test_model_named_in_camel_case_or_capitals(tmp_path, setup, call, expected):
    src = (
        "from flask import request\n"
        "from langchain_openai import ChatOpenAI\n"
        "from langchain.chains import LLMChain\n"
        "from openai import AsyncOpenAI\n"
        "from vendor.llm_runtime import Engine\n"
        "from reports.pdf import Renderer\n"
        "from app.adapters import OpenAIAdapter\n"
        "BOT = build()\n"
        "GENERATOR = build()\n"
        "REPORTS = build()\n"
        "def handle(user, tools, service, separator):\n"
        "    data = request.args.get('query')\n"
        f"    {setup or 'pass'}\n"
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
    "change",
    [
        "Item._meta.db_table = value",
        "Item._meta.db_table += value",
        "Item._meta = value",
        "setattr(Item._meta, 'db_table', value)",
        "vars(Item._meta)['db_table'] = value",
        "Item._meta.__dict__['db_table'] = value",
        "del Item._meta.db_table",
        "setattr(Item, '_meta', value)",
        "meta = Item._meta; meta.db_table = value",
        "Other = Item; Other._meta.db_table = value",
        "Other = Item; setattr(Other, '_meta', value)",
        "getattr(Item, '_meta').db_table = value",
        "object.__setattr__(Item, '_meta', value)",
        "apps.get_model('catalog', 'Item')._meta.db_table = value",
    ],
)
def test_migration_table_name_rewritten(tmp_path, change):
    """The table name is read from the model, so a model whose metadata the
    function rewrites is no longer the static one."""
    src = f"""
from django.db import migrations
def migrate(apps, schema_editor, value):
    Item = apps.get_model('catalog', 'Item')
    {change}
    table = schema_editor.quote_name(Item._meta.db_table)
    schema_editor.execute(f'LOCK TABLE {{table}}')
"""
    assert "SEC-PY_SQL_INJECTION" in analyze(tmp_path, src)


@pytest.mark.parametrize(
    "use",
    [
        "Item.objects.filter(name=value).delete()",
        "Item(name=value).save()",
        "column = Item._meta.get_field('name').column",
        "label = Item._meta.label_lower",
        "schema_editor.delete_model(Item)",
        "kind = ContentType.objects.get_for_model(model=Item)",
    ],
)
def test_migration_model_only_read(tmp_path, use):
    """Reading the model, or using it to change rows, leaves its table name
    alone."""
    src = f"""
from django.db import migrations
def migrate(apps, schema_editor, value):
    Item = apps.get_model('catalog', 'Item')
    {use}
    table = schema_editor.quote_name(Item._meta.db_table)
    schema_editor.execute(f'LOCK TABLE {{table}}')
"""
    assert "SEC-PY_SQL_INJECTION" not in analyze(tmp_path, src)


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
