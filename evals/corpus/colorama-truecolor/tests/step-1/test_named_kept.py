from colorama import Back, Fore, Style


def test_named_attributes_unchanged():
    assert Fore.RED == "\033[31m" and Fore.RESET == "\033[39m" and Fore.LIGHTWHITE_EX == "\033[97m"
    assert Back.BLUE == "\033[44m" and Style.BRIGHT == "\033[1m" and Style.RESET_ALL == "\033[0m"
