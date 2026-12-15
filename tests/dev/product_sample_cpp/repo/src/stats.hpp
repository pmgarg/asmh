// numstat library: summary statistics of a list of numbers (sample C++ product of the ASMH product validation tests).
#pragma once
#include <string>
#include <vector>

namespace numstat {
struct Summary { std::size_t count; double mean; double min; double max; };
bool parse(const std::string& text, std::vector<double>& out, std::string& error);  // whitespace-separated numbers
Summary summarise(const std::vector<double>& xs);                                     // xs must not be empty
std::string to_json(const Summary& s, int precision);
}
