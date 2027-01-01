// The library's own unit tests: they also pass on the project's wrong variants, whose defects only the protected tests see.
#include "numlib/numlib.hpp"
#include <cassert>
#include <cstdio>
int main() {
  assert(numlib::mean({1, 2, 3}) == 2.0);
  assert(numlib::median({1, 2, 3}) == 2.0);
  std::puts("unit tests: 2 passed");
  return 0;
}
