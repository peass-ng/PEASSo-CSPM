"""Hardware MFA requires an interactive IAM login profile."""

from peaso.checks import CHECKS


CHECK = next(check for check in CHECKS if check.id == "aws.claude_a.iam.prowler_user_hardware_mfa")


def test_programmatic_only_user_has_no_hardware_mfa_finding():
    user = {"LoginProfile": {"collection_status": "empty", "absent": True},
            "MFADevices": {"collection_status": "empty", "items": []}}
    assert CHECK.evaluate(user, {})[0] == "NOT_APPLICABLE"


def test_console_user_without_mfa_still_fails():
    user = {"LoginProfile": {"collection_status": "collected", "LoginProfile": {"UserName": "alice"}},
            "MFADevices": {"collection_status": "empty", "items": []}}
    assert CHECK.evaluate(user, {})[0] == "FAIL"
