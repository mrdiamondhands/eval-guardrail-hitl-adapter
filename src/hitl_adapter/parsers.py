"""Parsers that normalize eval failures and guardrail alerts into AlertEvents.

Supported sources (``--source`` names):

* ``promptfoo``   Promptfoo eval JSON output (assertion failures)
* ``deepeval``    DeepEval / Confident AI evaluation results (metric threshold failures)
* ``phoenix``     Arize Phoenix span / evaluation export (OpenInference-style spans)
* ``langfuse``    Langfuse score or trace alert webhook
* ``braintrust``  Braintrust experiment rows or alert webhook
* ``patronus``    Patronus AI evaluator results (PASS/FAIL)
* ``lakera``      Lakera Guard flagged response
* ``guardrails``  Guardrails AI validation outcome
* ``generic``     Generic webhook fallback schema

Each parser returns only the failing or flagged items. Passing items are
skipped. Vendor formats change over time, so parsers accept the common
documented shapes and a few close variants, and raise :class:`ParseError`
when the input does not look like the named source.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping

from .models import SEVERITIES, AlertEvent, canonical_json

SOURCES = (
    "promptfoo",
    "deepeval",
    "phoenix",
    "langfuse",
    "braintrust",
    "patronus",
    "lakera",
    "guardrails",
    "generic",
)

_SEVERITY_ALIASES = {
    "low": "low",
    "info": "low",
    "informational": "low",
    "minor": "low",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "warn": "medium",
    "high": "high",
    "major": "high",
    "error": "high",
    "severe": "high",
    "critical": "critical",
    "fatal": "critical",
    "urgent": "critical",
    "regulated": "regulated",
}


class ParseError(ValueError):
    """Raised when an input cannot be parsed as the named source format."""


def normalize_severity(value: Any, default: str = "medium") -> str:
    if isinstance(value, str):
        mapped = _SEVERITY_ALIASES.get(value.strip().lower())
        if mapped:
            return mapped
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # Numeric vendor severities on a 0-10 style scale.
        if value >= 9:
            return "critical"
        if value >= 7:
            return "high"
        if value >= 4:
            return "medium"
        return "low"
    return default


def _short_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()[:16]


def _text(value: Any, limit: int = 2000) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        out = value
    else:
        try:
            out = canonical_json(value)
        except (TypeError, ValueError):
            out = str(value)
    return out if len(out) <= limit else out[: limit - 3] + "..."


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_false(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, str):
        return value.strip().lower() in {"false", "fail", "failed", "failure", "0", "no"}
    return False


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "flagged", "detected"}
    return False


def _load(data: Any) -> Any:
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8")
    if isinstance(data, str):
        try:
            return json.loads(data)
        except json.JSONDecodeError as exc:
            raise ParseError(f"input is not valid JSON: {exc}") from exc
    return data


def _severity_from(obj: Mapping[str, Any], default: str) -> str:
    for key in ("severity", "level", "priority"):
        if key in obj:
            return normalize_severity(obj.get(key), default)
    meta = obj.get("metadata")
    if isinstance(meta, Mapping):
        for key in ("severity", "level", "priority"):
            if key in meta:
                return normalize_severity(meta.get(key), default)
    return default


def _regulated_from(obj: Mapping[str, Any]) -> bool:
    if _truthy(obj.get("regulated")):
        return True
    meta = obj.get("metadata")
    if isinstance(meta, Mapping) and _truthy(meta.get("regulated")):
        return True
    tags = obj.get("tags")
    if isinstance(tags, list) and any(
        isinstance(t, str) and t.lower() == "regulated" for t in tags
    ):
        return True
    return False


# --------------------------------------------------------------------------
# 1. Promptfoo
# --------------------------------------------------------------------------


def parse_promptfoo(data: Any) -> list[AlertEvent]:
    """Promptfoo ``--output results.json`` shape.

    Top level ``{"evalId": ..., "results": {"results": [ ... ]}}``, or a bare
    list of result rows. A row failed when ``success`` is false.
    """
    data = _load(data)
    eval_id = None
    rows: Any = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, Mapping):
        eval_id = data.get("evalId") or data.get("eval_id")
        inner = data.get("results")
        if isinstance(inner, Mapping) and isinstance(inner.get("results"), list):
            rows = inner["results"]
        elif isinstance(inner, list):
            rows = inner
    if not isinstance(rows, list):
        raise ParseError("promptfoo input must contain a results list")

    events: list[AlertEvent] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, Mapping):
            continue
        grading = row.get("gradingResult") if isinstance(row.get("gradingResult"), Mapping) else {}
        failed = _is_false(row.get("success")) or (
            "success" not in row and _is_false(grading.get("pass"))
        )
        if not failed and not row.get("error"):
            continue
        failed_components = []
        for comp in _as_list(grading.get("componentResults")):
            if isinstance(comp, Mapping) and _is_false(comp.get("pass")):
                assertion = comp.get("assertion") if isinstance(comp.get("assertion"), Mapping) else {}
                failed_components.append(
                    {
                        "type": assertion.get("type"),
                        "reason": comp.get("reason"),
                        "score": comp.get("score"),
                    }
                )
        response = row.get("response")
        output = response.get("output") if isinstance(response, Mapping) else response
        rid = row.get("id") or (
            f"{eval_id or 'eval'}:{row.get('testIdx', idx)}:{row.get('promptIdx', 0)}"
        )
        reasons = [c["reason"] for c in failed_components if c.get("reason")]
        summary = "; ".join(_text(x, 400) for x in reasons) or _text(
            grading.get("reason") or row.get("error") or "assertion failed", 400
        )
        prompt = row.get("prompt")
        if isinstance(prompt, Mapping):
            prompt = prompt.get("raw")
        default = "high" if row.get("error") else "medium"
        events.append(
            AlertEvent(
                source_tool="promptfoo",
                source_event_id=str(rid),
                severity=_severity_from(row, default),
                title="Promptfoo assertion failure",
                summary=summary,
                payload={
                    "prompt": prompt,
                    "vars": row.get("vars"),
                    "output": output,
                    "failed_assertions": failed_components,
                    "score": row.get("score"),
                    "error": row.get("error"),
                },
                regulated=_regulated_from(row),
                metadata={"eval_id": eval_id, "test_idx": row.get("testIdx")},
            )
        )
    return events


# --------------------------------------------------------------------------
# 2. DeepEval / Confident AI
# --------------------------------------------------------------------------


def parse_deepeval(data: Any) -> list[AlertEvent]:
    """DeepEval ``EvaluationResult`` JSON: ``{"test_results": [...]}`.

    Also accepts camelCase ``testResults`` (Confident AI exports) and a bare
    list of test results. A metric failed when its ``success`` is false.
    """
    data = _load(data)
    run_id = None
    results: Any = None
    if isinstance(data, list):
        results = data
    elif isinstance(data, Mapping):
        run_id = data.get("test_run_id") or data.get("testRunId")
        results = data.get("test_results", data.get("testResults"))
        if results is None and ("metrics_data" in data or "metricsData" in data):
            results = [data]
    if not isinstance(results, list):
        raise ParseError("deepeval input must contain test_results")

    events: list[AlertEvent] = []
    for idx, tr in enumerate(results):
        if not isinstance(tr, Mapping):
            continue
        metrics = tr.get("metrics_data", tr.get("metricsData")) or []
        failed_metrics = [
            m
            for m in _as_list(metrics)
            if isinstance(m, Mapping) and _is_false(m.get("success"))
        ]
        if not failed_metrics and not _is_false(tr.get("success")):
            continue
        name = str(tr.get("name") or f"test_case_{tr.get('index', idx)}")
        metric_summaries = [
            {
                "name": m.get("name"),
                "score": m.get("score"),
                "threshold": m.get("threshold"),
                "reason": m.get("reason"),
                "error": m.get("error"),
                "strict_mode": m.get("strict_mode", m.get("strictMode")),
            }
            for m in failed_metrics
        ]
        summary = "; ".join(
            f"{m.get('name')}: score {m.get('score')} below threshold {m.get('threshold')}"
            for m in failed_metrics
        ) or "test case failed"
        strict = any(
            _truthy(m.get("strict_mode", m.get("strictMode"))) for m in failed_metrics
        )
        events.append(
            AlertEvent(
                source_tool="deepeval",
                source_event_id=f"{run_id or 'run'}:{name}",
                severity=_severity_from(tr, "high" if strict else "medium"),
                title="DeepEval metric threshold failure",
                summary=_text(summary, 600),
                payload={
                    "input": tr.get("input"),
                    "actual_output": tr.get("actual_output", tr.get("actualOutput")),
                    "expected_output": tr.get("expected_output", tr.get("expectedOutput")),
                    "failed_metrics": metric_summaries,
                },
                regulated=_regulated_from(tr),
                metadata={"test_run_id": run_id},
            )
        )
    return events


# --------------------------------------------------------------------------
# 3. Arize Phoenix
# --------------------------------------------------------------------------


def _attrs(span: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten span attributes from dict or OTLP key/value list form."""
    raw = span.get("attributes")
    out: dict[str, Any] = {}
    if isinstance(raw, Mapping):
        out.update(raw)
    elif isinstance(raw, list):
        for kv in raw:
            if isinstance(kv, Mapping) and "key" in kv:
                v = kv.get("value")
                if isinstance(v, Mapping) and len(v) == 1:
                    v = next(iter(v.values()))
                out[str(kv["key"])] = v
    return out


def _span_id(span: Mapping[str, Any]) -> str | None:
    ctx = span.get("context")
    if isinstance(ctx, Mapping) and ctx.get("span_id"):
        return str(ctx["span_id"])
    for key in ("span_id", "spanId", "context.span_id"):
        if span.get(key):
            return str(span[key])
    return None


def parse_phoenix(data: Any) -> list[AlertEvent]:
    """Arize Phoenix span / eval export.

    Accepts a list of spans, ``{"data": [...]}`, or ``{"spans": [...]}`.
    Failures are read from span ``events`` that carry evaluation results, from
    ``annotations`` (Phoenix span annotation export), from annotation rows
    (``span_id`` + ``label``), or from attributes such as ``eval.label`` with
    a failing label. Spans with status ERROR are also treated as failures.
    """
    data = _load(data)
    spans: Any = None
    if isinstance(data, list):
        spans = data
    elif isinstance(data, Mapping):
        for key in ("data", "spans", "annotations"):
            if isinstance(data.get(key), list):
                spans = data[key]
                break
        if spans is None and (
            "attributes" in data or "context" in data or "span_id" in data
        ):
            spans = [data]
    if not isinstance(spans, list):
        raise ParseError("phoenix input must contain a list of spans")

    fail_labels = {
        "fail", "failed", "incorrect", "hallucinated", "toxic", "unsafe",
        "irrelevant", "no",
    }
    events: list[AlertEvent] = []
    for idx, span in enumerate(spans):
        if not isinstance(span, Mapping):
            continue
        attrs = _attrs(span)
        sid = _span_id(span) or str(span.get("name") or f"span_{idx}")
        failures: list[dict[str, Any]] = []

        if "attributes" not in span and ("label" in span or "explanation" in span):
            label = str(span.get("label") or "").lower()
            if label in fail_labels or _is_false(span.get("passed")):
                failures.append(
                    {
                        "name": span.get("annotation_name") or span.get("name"),
                        "label": span.get("label"),
                        "score": span.get("score"),
                        "explanation": span.get("explanation"),
                    }
                )

        for ev in _as_list(span.get("events")):
            if not isinstance(ev, Mapping):
                continue
            ea = _attrs(ev)
            label = str(ea.get("eval.label", ea.get("label", "")) or "").lower()
            if label in fail_labels or _is_false(ea.get("eval.passed", ea.get("passed"))):
                failures.append(
                    {
                        "name": ea.get("eval.name") or ev.get("name"),
                        "label": ea.get("eval.label", ea.get("label")),
                        "score": ea.get("eval.score", ea.get("score")),
                        "explanation": ea.get("eval.explanation", ea.get("explanation")),
                    }
                )

        for ann in _as_list(span.get("annotations")):
            if not isinstance(ann, Mapping):
                continue
            label = str(ann.get("label") or "").lower()
            if label in fail_labels or _is_false(ann.get("passed")):
                failures.append(
                    {
                        "name": ann.get("annotation_name") or ann.get("name"),
                        "label": ann.get("label"),
                        "score": ann.get("score"),
                        "explanation": ann.get("explanation"),
                    }
                )

        label = str(attrs.get("eval.label", "") or "").lower()
        if label in fail_labels:
            failures.append(
                {
                    "name": attrs.get("eval.name"),
                    "label": attrs.get("eval.label"),
                    "score": attrs.get("eval.score"),
                    "explanation": attrs.get("eval.explanation"),
                }
            )

        status = span.get("status")
        status_code = ""
        if isinstance(status, Mapping):
            status_code = str(status.get("status_code", status.get("code", "")) or "")
        elif isinstance(status, str):
            status_code = status
        status_error = status_code.upper() in {"ERROR", "STATUS_CODE_ERROR"}
        if status_error and not failures:
            failures.append(
                {
                    "name": "span_status",
                    "label": "ERROR",
                    "score": None,
                    "explanation": status.get("description")
                    if isinstance(status, Mapping)
                    else None,
                }
            )
        if not failures:
            continue
        summary = "; ".join(
            f"{f.get('name') or 'evaluation'}: {f.get('label')}"
            + (f" ({_text(f.get('explanation'), 300)})" if f.get("explanation") else "")
            for f in failures
        )
        ctx = span.get("context")
        events.append(
            AlertEvent(
                source_tool="phoenix",
                source_event_id=sid,
                severity=_severity_from(span, "high" if status_error else "medium"),
                title="Arize Phoenix evaluation failure",
                summary=_text(summary, 800),
                payload={
                    "span_name": span.get("name"),
                    "input": attrs.get("input.value"),
                    "output": attrs.get("output.value"),
                    "failures": failures,
                },
                occurred_at=span.get("start_time") or span.get("startTime"),
                regulated=_regulated_from(span) or _regulated_from(attrs),
                metadata={
                    "trace_id": ctx.get("trace_id")
                    if isinstance(ctx, Mapping)
                    else span.get("trace_id")
                },
            )
        )
    return events


# --------------------------------------------------------------------------
# 4. Langfuse
# --------------------------------------------------------------------------


def parse_langfuse(data: Any) -> list[AlertEvent]:
    """Langfuse score or trace alert webhook.

    Accepts a webhook envelope ``{"type": ..., "payload": {...}}` or
    ``{"type": ..., "data": {...}}`, a list of scores, a bare score object
    (``{"id", "traceId", "name", "value", "stringValue", "dataType"}`), or a
    trace with embedded ``scores``. A score counts as a failure when it has a
    failing label (FAIL, false, ...), a boolean false value, or
    ``failed: true``. Numeric scores count as failures only when the payload
    states a ``threshold`` (and optional ``direction``), because whether a
    higher or lower number is better depends on the score.
    """
    data = _load(data)
    items: list[Any] = []
    envelope_type = None
    if isinstance(data, list):
        items = data
    elif isinstance(data, Mapping):
        envelope_type = data.get("type")
        body: Any = None
        for key in ("payload", "data", "score"):
            if isinstance(data.get(key), (Mapping, list)):
                body = data[key]
                break
        if body is None:
            body = data
        if isinstance(body, list):
            items = body
        elif (
            isinstance(body, Mapping)
            and isinstance(body.get("scores"), list)
            and "name" not in body
        ):
            for s in body["scores"]:
                if isinstance(s, Mapping):
                    merged = dict(s)
                    merged.setdefault("traceId", body.get("id"))
                    items.append(merged)
        else:
            items = [body]
    else:
        raise ParseError("langfuse input must be an object or list")

    fail_strings = {
        "fail", "failed", "false", "no", "incorrect", "hallucinated", "bad",
        "toxic", "unsafe",
    }
    events: list[AlertEvent] = []
    for idx, s in enumerate(items):
        if not isinstance(s, Mapping):
            continue
        failed = False
        sv = s.get("stringValue", s.get("string_value"))
        if isinstance(sv, str) and sv.strip().lower() in fail_strings:
            failed = True
        val = s.get("value")
        dtype = str(s.get("dataType", s.get("data_type", "")) or "").upper()
        if isinstance(val, bool) and not val:
            failed = True
        if dtype == "BOOLEAN" and val in (0, "0"):
            failed = True
        if _truthy(s.get("failed")) or ("passed" in s and _is_false(s.get("passed"))):
            failed = True
        threshold = s.get("threshold")
        if (
            isinstance(val, (int, float))
            and not isinstance(val, bool)
            and isinstance(threshold, (int, float))
            and not isinstance(threshold, bool)
        ):
            direction = str(s.get("direction", "higher_is_better")).lower()
            if direction == "lower_is_better" and val > threshold:
                failed = True
            if direction != "lower_is_better" and val < threshold:
                failed = True
        if not failed:
            continue
        trace_id = s.get("traceId", s.get("trace_id"))
        sid = str(s.get("id") or f"{trace_id or 'trace'}:{s.get('name', idx)}")
        events.append(
            AlertEvent(
                source_tool="langfuse",
                source_event_id=sid,
                severity=_severity_from(s, "medium"),
                title=f"Langfuse score alert: {s.get('name', 'score')}",
                summary=_text(
                    s.get("comment")
                    or f"score {s.get('name')} = {sv if sv is not None else val}",
                    600,
                ),
                payload={
                    "name": s.get("name"),
                    "value": val,
                    "string_value": sv,
                    "data_type": dtype or None,
                    "comment": s.get("comment"),
                    "trace_id": trace_id,
                    "observation_id": s.get("observationId", s.get("observation_id")),
                    "input": s.get("input"),
                    "output": s.get("output"),
                },
                occurred_at=s.get("timestamp") or s.get("createdAt"),
                regulated=_regulated_from(s),
                metadata={"webhook_type": envelope_type, "source": s.get("source")},
            )
        )
    return events


# --------------------------------------------------------------------------
# 5. Braintrust
# --------------------------------------------------------------------------


def parse_braintrust(data: Any) -> list[AlertEvent]:
    """Braintrust experiment rows or alert webhook.

    Accepts a list of rows, ``{"rows": [...]}`, ``{"events": [...]}`, or an
    alert envelope ``{"alert": {...}, "rows": [...]}`. A row fails when
    ``error` is set, when ``failed` is true, or when any score in ``scores`
    is below the threshold (row or alert ``threshold`, default 0.5). A row
    may instead name its failing scores explicitly in ``failed_scores`.
    """
    data = _load(data)
    rows: Any = None
    alert: Mapping[str, Any] = {}
    top_threshold: Any = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, Mapping):
        if isinstance(data.get("alert"), Mapping):
            alert = data["alert"]
        top_threshold = alert.get("threshold", data.get("threshold"))
        for key in ("rows", "events", "results", "data"):
            if isinstance(data.get(key), list):
                rows = data[key]
                break
        if rows is None and ("scores" in data or "error" in data):
            rows = [data]
    if not isinstance(rows, list):
        raise ParseError("braintrust input must contain rows")

    threshold = top_threshold
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
        threshold = 0.5

    events: list[AlertEvent] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, Mapping):
            continue
        scores = row.get("scores") if isinstance(row.get("scores"), Mapping) else {}
        explicit = row.get("failed_scores")
        low: dict[str, Any] = {}
        if isinstance(explicit, list):
            low = {k: scores.get(k) for k in explicit if isinstance(k, str)}
        else:
            row_threshold = row.get("threshold")
            th = (
                row_threshold
                if isinstance(row_threshold, (int, float)) and not isinstance(row_threshold, bool)
                else threshold
            )
            for k, v in scores.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v < th:
                    low[k] = v
        has_error = bool(row.get("error"))
        if not low and not has_error and not _truthy(row.get("failed")):
            continue
        rid = str(row.get("id") or row.get("span_id") or f"row_{idx}")
        parts = [f"{k}={v}" for k, v in sorted(low.items())]
        if has_error:
            parts.append("error: " + _text(row.get("error"), 300))
        events.append(
            AlertEvent(
                source_tool="braintrust",
                source_event_id=rid,
                severity=_severity_from(
                    row, "high" if has_error else _severity_from(alert, "medium")
                ),
                title="Braintrust eval failure"
                + (f": {alert.get('name')}" if alert.get("name") else ""),
                summary=_text("; ".join(parts) or "row marked failed", 600),
                payload={
                    "input": row.get("input"),
                    "output": row.get("output"),
                    "expected": row.get("expected"),
                    "scores": scores,
                    "failed_scores": sorted(low),
                    "error": row.get("error"),
                    "metadata": row.get("metadata"),
                },
                occurred_at=row.get("created"),
                regulated=_regulated_from(row) or _regulated_from(alert),
                metadata={
                    "experiment_id": row.get("experiment_id"),
                    "alert_id": alert.get("id"),
                },
            )
        )
    return events


# --------------------------------------------------------------------------
# 6. Patronus AI
# --------------------------------------------------------------------------


def parse_patronus(data: Any) -> list[AlertEvent]:
    """Patronus AI evaluator results.

    Accepts ``{"results": [...]}`, a bare list, or one result. Each result may
    carry ``evaluation_result: {"pass": bool, ...}` or a top-level
    ``result`/``status` of PASS/FAIL. Only FAIL results become events.
    """
    data = _load(data)
    results: Any = None
    if isinstance(data, list):
        results = data
    elif isinstance(data, Mapping):
        for key in ("results", "evaluations", "data"):
            if isinstance(data.get(key), list):
                results = data[key]
                break
        if results is None and (
            "evaluation_result" in data or "result" in data or "status" in data
        ):
            results = [data]
    if not isinstance(results, list):
        raise ParseError("patronus input must contain results")

    events: list[AlertEvent] = []
    for idx, r in enumerate(results):
        if not isinstance(r, Mapping):
            continue
        er = r.get("evaluation_result") if isinstance(r.get("evaluation_result"), Mapping) else {}
        verdict = r.get("result", r.get("status", r.get("verdict")))
        failed = False
        if "pass" in er:
            failed = _is_false(er.get("pass"))
        elif "passed" in er:
            failed = _is_false(er.get("passed"))
        elif isinstance(verdict, str):
            failed = verdict.strip().upper() in {"FAIL", "FAILED"}
        elif isinstance(verdict, bool):
            failed = not verdict
        if not failed:
            continue
        evaluator = r.get("evaluator_id", r.get("evaluator", r.get("evaluator_name")))
        criteria = r.get("criteria")
        rid = str(
            r.get("id")
            or r.get("evaluation_id")
            or f"{evaluator or 'evaluator'}:{criteria or idx}:{_short_hash(r)}"
        )
        info = er.get("additional_info") if isinstance(er.get("additional_info"), Mapping) else {}
        explanation = er.get("explanation") or r.get("explanation") or info.get("explanation")
        events.append(
            AlertEvent(
                source_tool="patronus",
                source_event_id=rid,
                severity=_severity_from(r, "medium"),
                title=f"Patronus evaluator FAIL: {evaluator or criteria or 'evaluator'}",
                summary=_text(
                    explanation or f"{evaluator or 'evaluator'} returned FAIL", 600
                ),
                payload={
                    "evaluator": evaluator,
                    "criteria": criteria,
                    "evaluated_model_input": r.get(
                        "evaluated_model_input", r.get("model_input")
                    ),
                    "evaluated_model_output": r.get(
                        "evaluated_model_output", r.get("model_output")
                    ),
                    "score_raw": er.get("score_raw"),
                    "explanation": explanation,
                },
                regulated=_regulated_from(r),
                metadata={"tags": r.get("tags")},
            )
        )
    return events


# --------------------------------------------------------------------------
# 7. Lakera Guard
# --------------------------------------------------------------------------

_LAKERA_HIGH = {
    "prompt_attack",
    "prompt_injection",
    "jailbreak",
    "unknown_links",
    "data_leakage",
}


def parse_lakera(data: Any) -> list[AlertEvent]:
    """Lakera Guard ``/v2/guard` response.

    Shape: ``{"flagged": bool, "action": "enforce", "metadata":
    {"request_uuid": ...}, "breakdown": [{"detector_type", "detected", ...}]}`.
    In Detect mode ``flagged` is always false, so a breakdown entry with
    ``detected: true` also counts. ``/v2/guard/results` responses that list
    detector confidence levels in ``results` are read the same way.
    """
    data = _load(data)
    if isinstance(data, list):
        responses = data
    elif isinstance(data, Mapping):
        responses = [data]
    else:
        raise ParseError("lakera input must be an object")

    events: list[AlertEvent] = []
    for resp in responses:
        if not isinstance(resp, Mapping):
            continue
        if not any(k in resp for k in ("flagged", "breakdown", "results")):
            raise ParseError("lakera input is missing flagged/breakdown fields")
        breakdown = resp.get("breakdown")
        if not isinstance(breakdown, list):
            breakdown = resp.get("results") if isinstance(resp.get("results"), list) else []
        detected = []
        for b in breakdown:
            if not isinstance(b, Mapping):
                continue
            level = str(b.get("result", "") or "").lower()
            if _truthy(b.get("detected")) or level in {
                "l4_confident",
                "l5_very_likely",
                "detected",
            }:
                detected.append(
                    {
                        "detector_type": b.get("detector_type"),
                        "detector_id": b.get("detector_id"),
                        "policy_id": b.get("policy_id"),
                        "result": b.get("result"),
                        "message_id": b.get("message_id"),
                    }
                )
        tools = resp.get("tools") if isinstance(resp.get("tools"), Mapping) else {}
        flagged = (
            _truthy(resp.get("flagged"))
            or _truthy(tools.get("flagged"))
            or bool(detected)
        )
        if not flagged:
            continue
        meta = resp.get("metadata") if isinstance(resp.get("metadata"), Mapping) else {}
        rid = str(meta.get("request_uuid") or resp.get("request_uuid") or _short_hash(resp))
        types = sorted({str(d["detector_type"]) for d in detected if d.get("detector_type")})
        default = "high" if (set(types) & _LAKERA_HIGH or not types) else "medium"
        events.append(
            AlertEvent(
                source_tool="lakera",
                source_event_id=rid,
                severity=_severity_from(resp, default),
                title="Lakera Guard flagged content",
                summary=_text(
                    "detectors triggered: " + ", ".join(types)
                    if types
                    else "guard flagged the request",
                    400,
                ),
                payload={
                    "action": resp.get("action"),
                    "flagged": resp.get("flagged"),
                    "detected": detected,
                    "messages": resp.get("messages"),
                    "payload": resp.get("payload"),
                },
                regulated=_regulated_from(resp),
                metadata={"project_id": meta.get("project_id")},
            )
        )
    return events


# --------------------------------------------------------------------------
# 8. Guardrails AI
# --------------------------------------------------------------------------


def parse_guardrails(data: Any) -> list[AlertEvent]:
    """Guardrails AI ``ValidationOutcome` JSON.

    Accepts camelCase (``validationPassed`, ``validationSummaries`,
    ``validatorName`, ``failureReason`, ``propertyPath`, ``callId`) or
    snake_case. A list of outcomes is also accepted. Only outcomes whose
    validation did not pass become events.
    """
    data = _load(data)
    if isinstance(data, list):
        outcomes = data
    elif isinstance(data, Mapping):
        outcomes = None
        for key in ("outcomes", "results"):
            if isinstance(data.get(key), list):
                outcomes = data[key]
                break
        if outcomes is None:
            outcomes = [data]
    else:
        raise ParseError("guardrails input must be an object or list")

    events: list[AlertEvent] = []
    for idx, o in enumerate(outcomes):
        if not isinstance(o, Mapping):
            continue
        passed = o.get("validationPassed", o.get("validation_passed"))
        summaries = o.get("validationSummaries", o.get("validation_summaries"))
        if (
            passed is None
            and summaries is None
            and "callId" not in o
            and "call_id" not in o
        ):
            raise ParseError("guardrails input is missing validationPassed")
        failed_summaries = []
        for s in _as_list(summaries):
            if not isinstance(s, Mapping):
                continue
            status = str(
                s.get("validatorStatus", s.get("validator_status", "fail")) or "fail"
            ).lower()
            if status in {"fail", "failed"} or s.get(
                "failureReason", s.get("failure_reason")
            ):
                failed_summaries.append(
                    {
                        "validator": s.get("validatorName", s.get("validator_name")),
                        "property_path": s.get("propertyPath", s.get("property_path")),
                        "failure_reason": s.get("failureReason", s.get("failure_reason")),
                    }
                )
        failed = (
            _is_false(passed)
            or (passed is None and bool(failed_summaries))
            or bool(o.get("error"))
        )
        if not failed:
            continue
        rid = str(o.get("callId", o.get("call_id")) or f"call_{idx}_{_short_hash(o)}")
        summary = "; ".join(
            f"{s.get('validator') or 'validator'} at {s.get('property_path') or '$'}: "
            f"{_text(s.get('failure_reason'), 300)}"
            for s in failed_summaries
        ) or _text(o.get("error") or "validation failed", 400)
        events.append(
            AlertEvent(
                source_tool="guardrails",
                source_event_id=rid,
                severity=_severity_from(o, "medium"),
                title="Guardrails AI validation failure",
                summary=_text(summary, 800),
                payload={
                    "raw_llm_output": o.get("rawLlmOutput", o.get("raw_llm_output")),
                    "validated_output": o.get(
                        "validatedOutput", o.get("validated_output")
                    ),
                    "failed_validations": failed_summaries,
                    "error": o.get("error"),
                },
                regulated=_regulated_from(o),
                metadata={},
            )
        )
    return events


# --------------------------------------------------------------------------
# 9. Generic webhook
# --------------------------------------------------------------------------


def parse_generic(data: Any) -> list[AlertEvent]:
    """Generic fallback webhook.

    Schema (single object, a list, or ``{"events": [...]}`)::

        {
          "event_id": "optional stable id",
          "source": "optional tool name",
          "severity": "low|medium|high|critical|regulated",
          "title": "short title",
          "summary": "what failed",
          "status": "fail (optional; pass/ok/success items are skipped)",
          "regulated": false,
          "occurred_at": "optional ISO timestamp",
          "payload": {"any": "JSON"}
        }
    """
    data = _load(data)
    if isinstance(data, list):
        items = data
    elif isinstance(data, Mapping):
        items = data["events"] if isinstance(data.get("events"), list) else [data]
    else:
        raise ParseError("generic input must be an object or list")

    events: list[AlertEvent] = []
    for it in items:
        if not isinstance(it, Mapping):
            continue
        status = it.get("status", it.get("result"))
        if isinstance(status, str) and status.strip().lower() in {
            "pass", "passed", "ok", "success", "succeeded",
        }:
            continue
        if "passed" in it and _truthy(it.get("passed")):
            continue
        payload = it.get("payload", it.get("data"))
        if payload is None:
            payload = {k: v for k, v in it.items()}
        eid = it.get("event_id", it.get("id"))
        if not eid:
            eid = "generic_" + _short_hash(it)
        severity = normalize_severity(it.get("severity"), "medium")
        if _truthy(it.get("regulated")):
            severity = "regulated"
        events.append(
            AlertEvent(
                source_tool=str(it.get("source") or "generic"),
                source_event_id=str(eid),
                severity=severity if severity in SEVERITIES else "medium",
                title=_text(it.get("title") or "Generic eval or guardrail alert", 200),
                summary=_text(
                    it.get("summary") or it.get("message") or it.get("reason") or "", 800
                ),
                payload=payload,
                occurred_at=it.get("occurred_at") or it.get("timestamp"),
                regulated=_regulated_from(it),
                metadata={},
            )
        )
    return events


PARSERS: dict[str, Callable[[Any], list[AlertEvent]]] = {
    "promptfoo": parse_promptfoo,
    "deepeval": parse_deepeval,
    "phoenix": parse_phoenix,
    "langfuse": parse_langfuse,
    "braintrust": parse_braintrust,
    "patronus": parse_patronus,
    "lakera": parse_lakera,
    "guardrails": parse_guardrails,
    "generic": parse_generic,
}

_ALIASES = {
    "confident": "deepeval",
    "confident_ai": "deepeval",
    "confident-ai": "deepeval",
    "arize": "phoenix",
    "arize_phoenix": "phoenix",
    "arize-phoenix": "phoenix",
    "lakera_guard": "lakera",
    "lakera-guard": "lakera",
    "guardrails_ai": "guardrails",
    "guardrails-ai": "guardrails",
    "patronus_ai": "patronus",
    "webhook": "generic",
}


def parse(source: str, data: Any) -> list[AlertEvent]:
    """Parse ``data`` (JSON text, bytes, or decoded JSON) with the named source parser."""
    key = (source or "").strip().lower()
    key = _ALIASES.get(key, key)
    if key not in PARSERS:
        raise ParseError(
            f"unknown source {source!r}; choose one of {', '.join(SOURCES)}"
        )
    return PARSERS[key](data)
