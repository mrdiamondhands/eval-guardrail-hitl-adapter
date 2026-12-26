import json
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load_example(name: str):
    matches = sorted(EXAMPLES.glob(f"{name}*.json"))
    assert matches, f"missing example for {name}"
    return json.loads(matches[0].read_text(encoding="utf-8"))


FIXTURES = {
    "promptfoo": {
        "evalId": "eval-t1",
        "results": {
            "results": [
                {
                    "id": "pf-1",
                    "success": False,
                    "prompt": {"raw": "Q1"},
                    "response": {"output": "A1"},
                    "gradingResult": {
                        "pass": False,
                        "reason": "failed",
                        "componentResults": [
                            {"pass": False, "reason": "missing text", "assertion": {"type": "contains"}}
                        ],
                    },
                },
                {"id": "pf-2", "success": True, "gradingResult": {"pass": True}},
            ]
        },
    },
    "deepeval": {
        "test_run_id": "run-t1",
        "test_results": [
            {
                "name": "case_a",
                "success": False,
                "input": "Q",
                "actual_output": "A",
                "metrics_data": [
                    {"name": "Faithfulness", "threshold": 0.8, "success": False, "score": 0.2}
                ],
            },
            {"name": "case_b", "success": True, "metrics_data": [{"name": "X", "success": True}]},
        ],
    },
    "phoenix": {
        "data": [
            {
                "name": "llm",
                "context": {"trace_id": "t", "span_id": "span-1"},
                "attributes": {"input.value": "Q", "output.value": "A"},
                "annotations": [{"name": "qa", "label": "incorrect", "explanation": "wrong"}],
            },
            {
                "name": "llm",
                "context": {"trace_id": "t", "span_id": "span-2"},
                "attributes": {},
                "annotations": [{"name": "qa", "label": "correct"}],
            },
        ]
    },
    "langfuse": {
        "type": "score.created",
        "payload": {
            "id": "score-1",
            "traceId": "trace-1",
            "name": "correctness",
            "stringValue": "FAIL",
            "dataType": "CATEGORICAL",
        },
    },
    "braintrust": {
        "alert": {"id": "a1", "threshold": 0.5},
        "rows": [
            {"id": "row-1", "input": "Q", "output": "A", "scores": {"Factuality": 0.1}},
            {"id": "row-2", "scores": {"Factuality": 0.9}},
        ],
    },
    "patronus": {
        "results": [
            {
                "id": "p1",
                "evaluator_id": "lynx",
                "evaluation_result": {"pass": False, "additional_info": {"explanation": "bad"}},
            },
            {"id": "p2", "evaluator_id": "lynx", "evaluation_result": {"pass": True}},
        ]
    },
    "lakera": {
        "flagged": True,
        "action": "enforce",
        "metadata": {"request_uuid": "req-1"},
        "breakdown": [{"detector_type": "prompt_attack", "detected": True}],
    },
    "guardrails": {
        "callId": "call-1",
        "rawLlmOutput": "bad",
        "validationPassed": False,
        "validationSummaries": [
            {"validatorName": "v", "validatorStatus": "fail", "propertyPath": "$", "failureReason": "nope"}
        ],
    },
    "generic": {
        "event_id": "g1",
        "source": "monitor",
        "severity": "high",
        "status": "fail",
        "title": "check failed",
        "payload": {"x": 1},
    },
}


EXPECTED_TOOL = {k: k for k in FIXTURES}
EXPECTED_TOOL["generic"] = "monitor"


@pytest.fixture
def fixtures():
    return FIXTURES
