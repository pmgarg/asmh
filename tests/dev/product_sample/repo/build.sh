#!/bin/sh
# Package the product: dist/expenses_app.tar.gz
set -eu
rm -rf dist && mkdir -p dist
tar -czf dist/expenses_app.tar.gz expenses_app
