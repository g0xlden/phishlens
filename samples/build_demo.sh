#!/bin/sh
set -eu

rm -rf site
phishlens build-site samples --out-dir site
