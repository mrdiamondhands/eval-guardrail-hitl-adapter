import json

import pytest

from conftest import EXPECTED_TOOL, FIXTURES, load_example
from hitl_adapter.models import SEVERITIES
from hitl_adapter.parsers import SOURCES, ParseError, parse


def test_nine_sources_registered():
    assert len(SOURCES) == 9
    assert set(SOURCES) == set(FIXTURES)


@pytest.mark.parametrize("source", SOURCES)
def test_parser_returns_only_failures(source):
    events = parse(source, FIXTURES[source])
    assert len(events) == 1, source
    ev = events[0]
    assert ev.source_tool == EXPECTED_TOOL[source]
    assert ev.source_event_id
    assert ev.severity in SEVERITIES
    assert ev.title


@pytest.mark.parametrize("source", SOURCES)
def test_parser_accepts_json_text(source):
    assert parse(source, json.dumps(FIXTURES[source])) == parse(source, FIXTURES[source])


@pytest.mark.parametrize(
    "source",
    ["promptfoo", "deepeval", "lakera", "generic", "phoenix", "langfuse", "braintrust", "patronus", "guardrails"],
)
def test_examples_parse(source):
    events = parse(source, load_example(source))
    assert events, source


def test_promptfoo_ids_and_bare_list():
    events = parse("promptfoo", FIXTURES["promptfoo"])
    assert events[0].source_event_id == "pf-1"
    assert events[0].payload["failed_assertions"][0]["type"] == "contains"
    bare = FIXTURES["promptfoo"]["results"]["results"]
    assert len(parse("promptfoo", bare)) == 1


def test_promptfoo_error_row_is_high():
    data = {"results": [{"id": "e", "success": False, "error": "provider timeout"}]}
    assert parse("promptfoo", data)[0].severity == "high"


def test_deepeval_camel_case():
    data = {
        "testRunId": "r",
        "testResults": [
            {"name": "c", "success": False, "metricsData": [{"name": "m", "success": False, "threshold": 1, "score": 0}]}
        ],
    }
    ev = parse("deepeval", data)[0]
    assert ev.source_event_id == "r:c"


def test_phoenix_span_event_and_status_error_and_otlp_attrs():
    spans = [
        {
            "context": {"span_id": "s-ev"},
            "attributes": [{"key": "output.value", "value": {"stringValue": "A"}}],
            "events": [{"name": "evaluation", "attributes": {"eval.label": "hallucinated", "eval.name": "hallucination"}}],
        },
        {"context": {"span_id": "s-err"}, "status": {"status_code": "ERROR", "description": "boom"}},
    ]
    events = parse("phoenix", spans)
    assert [e.source_event_id for e in events] == ["s-ev", "s-err"]
    assert events[0].payload["output"] == "A"
    assert events[1].severity == "high"


def test_phoenix_annotation_rows():
    rows = [{"span_id": "ann-1", "name": "toxicity", "label": "toxic"}, {"span_id": "ann-2", "label": "safe"}]
    events = parse("phoenix", rows)
    assert [e.source_event_id for e in events] == ["ann-1"]


def test_langfuse_numeric_threshold_and_trace_scores_and_pass():
    assert parse("langfuse", {"id": "s", "name": "n", "value": 0.2, "threshold": 0.5})
    assert not parse("langfuse", {"id": "s", "name": "n", "value": 0.9, "threshold": 0.5})
    assert parse("langfuse", {"id": "s", "name": "tox", "value": 0.9, "threshold": 0.5, "direction": "lower_is_better"})
    trace = {"data": {"id": "tr", "scores": [{"id": "a", "name": "x", "stringValue": "fail"}, {"id": "b", "name": "y", "stringValue": "pass"}]}}
    events = parse("langfuse", trace)
    assert [e.source_event_id for e in events] == ["a"]
    assert parse("langfuse", {"id": "ok", "name": "n", "stringValue": "PASS"}) == []


def test_braintrust_error_and_explicit_failed_scores():
    rows = [
        {"id": "err", "error": "scorer crashed", "scores": {}},
        {"id": "expl", "scores": {"a": 0.99}, "failed_scores": ["a"]},
        {"id": "ok", "scores": {"a": 0.99}},
    ]
    events = parse("braintrust", rows)
    assert [e.source_event_id for e in events] == ["err", "expl"]
    assert events[0].severity == "high"


def test_patronus_pass_fail_strings():
    data = [{"id": "1", "evaluator": "e", "result": "FAIL"}, {"id": "2", "evaluator": "e", "result": "PASS"}]
    events = parse("patronus", data)
    assert [e.source_event_id for e in events] == ["1"]


def test_lakera_detect_mode_breakdown_and_clean():
    detect = {"flagged": False, "breakdown": [{"detector_type": "moderated_content", "detected": True}]}
    events = parse("lakera", detect)
    assert len(events) == 1 and events[0].severity == "medium"
    assert parse("lakera", {"flagged": False, "breakdown": [{"detector_type": "prompt_attack", "detected": False}]}) == []


def test_guardrails_snake_case_and_pass():
    data = {
        "call_id": "c9",
        "validation_passed": False,
        "validation_summaries": [{"validator_name": "v", "failure_reason": "bad", "property_path": "$"}],
    }
    assert parse("guardrails", data)[0].source_event_id == "c9"
    assert parse("guardrails", {"callId": "ok", "validationPassed": True, "validationSummaries": []}) == []


def test_generic_list_regulated_and_missing_id_is_stable():
    data = {"events": [{"regulated": True, "title": "x"}, {"status": "pass"}]}
    a = parse("generic", data)
    b = parse("generic", data)
    assert len(a) == 1
    assert a[0].severity == "regulated"
    assert a[0].source_event_id == b[0].source_event_id


def test_aliases():
    assert parse("arize-phoenix", FIXTURES["phoenix"])
    assert parse("confident-ai", FIXTURES["deepeval"])
    assert parse("webhook", FIXTURES["generic"])


def test_unknown_source_and_bad_json():
    with pytest.raises(ParseError):
        parse("not-a-tool", {})
    with pytest.raises(ParseError):
        parse("promptfoo", "{not json")
    with pytest.raises(ParseError):
        parse("promptfoo", {"hello": "world"})
    with pytest.raises(ParseError):
        parse("lakera", {"hello": "world"})
