from deltagate.fuzzer import fuzz, generate, local, reference


def test_seed_is_reproducible():
    assert generate(711) == generate(711)


def test_independent_local_differential_corpus():
    issues = fuzz(300, seed=7)
    assert not issues, [issue.case.seed for issue in issues[:10]]


def test_fuzzer_explicit_deny():
    from deltagate.fuzzer import FuzzCase
    case = FuzzCase(1, {"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]},
                                  {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]}]},
                    "iam:CreateUser", "*", {})
    assert reference(case) == local(case) == "explicitDeny"
