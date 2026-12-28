import io

import pytest

from colorama import AnsiToWin32, Back, Fore


def test_fore_back_rgb():
    assert Fore.rgb(255, 128, 0) == "\033[38;2;255;128;0m"
    assert Back.rgb(0, 0, 64) == "\033[48;2;0;0;64m"
    assert Fore.rgb(1, 2, 3) == "\033[38;2;1;2;3m" and Back.rgb(1, 2, 3) == "\033[48;2;1;2;3m"
    assert Fore.rgb(0, 0, 255) == "\033[38;2;0;0;255m" and Back.rgb(255, 255, 255) == "\033[48;2;255;255;255m"


@pytest.mark.parametrize("args", [(256, 0, 0), (-1, 0, 0), (1.0, 2, 3), (True, 0, 0), ("1", 2, 3)],
                         ids=["high", "negative", "float", "bool", "str"])
def test_rgb_validation(args):
    with pytest.raises(ValueError):
        Fore.rgb(*args)
    with pytest.raises(ValueError):
        Back.rgb(*args)


def test_strip_removes_truecolor():
    out = io.StringIO()
    AnsiToWin32(out, convert=False, strip=True).write(Fore.rgb(1, 2, 3) + "hi" + Back.rgb(4, 5, 6) + "!")
    assert out.getvalue() == "hi!"


@pytest.mark.parametrize("args", [(0, 256, 0), (0, 0, -1), (0, True, 0), (0, 0, 2.5)],
                         ids=["green-high", "blue-negative", "green-bool", "blue-float"])
def test_rgb_validation_other_components(args):
    # B2 applies to each component, not only the first.
    with pytest.raises(ValueError):
        Fore.rgb(*args)
    with pytest.raises(ValueError):
        Back.rgb(*args)
    assert Fore.rgb(0, 255, 0) == "\033[38;2;0;255;0m"
