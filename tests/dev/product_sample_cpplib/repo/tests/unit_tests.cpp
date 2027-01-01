// The library's own unit tests: they pass on every seeded variant (the defects are outside what they assert).
#include "numlib/numlib.hpp"
#include <cassert>
#include <cstdio>
int main() {
  assert(numlib::mean({1, 2, 3}) == 2.0);
  assert(numlib::median({3, 1, 2}) == 2.0);
  assert(numlib::count_above({1, 5, 9}, 4) == 2);
  assert(numlib::format_fixed(1.5, 1) == "1.5");
  std::puts("unit tests: 4 passed");
  return 0;
}
