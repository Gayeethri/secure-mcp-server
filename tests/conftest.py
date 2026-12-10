from __future__ import annotations

import pytest

from tests.helpers import mint_token


@pytest.fixture
def mint():
    return mint_token
