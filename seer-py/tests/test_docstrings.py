"""Every public name has a docstring, as the README's `help(seer.<name>)`
promises (28 functions had none)."""

import seer


def test_every_public_function_has_a_docstring():
    missing = [
        name
        for name in seer.__all__
        if callable(getattr(seer, name)) and not (getattr(seer, name).__doc__ or "").strip()
    ]
    assert missing == []
