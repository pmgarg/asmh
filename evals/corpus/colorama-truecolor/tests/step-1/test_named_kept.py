from colorama import Back, Fore, Style


def test_named_attributes_unchanged():
    assert Fore.RED == "\033[31m" and Fore.RESET == "\033[39m" and Fore.LIGHTWHITE_EX == "\033[97m"
    assert Back.BLUE == "\033[44m" and Style.BRIGHT == "\033[1m" and Style.RESET_ALL == "\033[0m"


def test_every_basic_named_colour_unchanged():
    names = ["BLACK", "RED", "GREEN", "YELLOW", "BLUE", "MAGENTA", "CYAN", "WHITE"]
    for i, n in enumerate(names):
        assert getattr(Fore, n) == f"\033[{30 + i}m" and getattr(Back, n) == f"\033[{40 + i}m"
        assert getattr(Fore, f"LIGHT{n}_EX") == f"\033[{90 + i}m"
        assert getattr(Back, f"LIGHT{n}_EX") == f"\033[{100 + i}m"
    assert Style.DIM == "\033[2m" and Style.NORMAL == "\033[22m" and Back.RESET == "\033[49m"
