"""SCP statement summaries list every action and resource (#332, X-M06 class)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
from organizations_export import analyze_scp_content  # noqa: E402


class TestAnalyzeScpContent:
    def test_statement_with_many_actions_lists_all_sorted(self):
        actions = [f"ec2:Action{i:02d}" for i in range(15)]
        doc = {"Statement": [{"Effect": "Deny", "Action": list(reversed(actions)), "Resource": "*"}]}

        out = analyze_scp_content(json.dumps(doc))

        assert out == f"Statement 1: Deny on {', '.join(actions)}"
        assert "actions;" not in out and "15 actions" not in out

    def test_many_resources_listed_and_conditions_noted(self):
        resources = [f"arn:aws:s3:::b{i}" for i in range(5)]
        doc = {"Statement": [{"Effect": "Deny", "Action": "s3:*", "Resource": resources,
                              "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}]}

        out = analyze_scp_content(json.dumps(doc))

        for r in resources:
            assert r in out
        assert out.endswith("with conditions")
        assert "5 resources" not in out
