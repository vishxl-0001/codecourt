#!/usr/bin/env bash
# Simple benchmark: single model vs CodeCourt on 400 samples (200 buggy + 200 clean), same samples & scoring.
# 1) python datagen.py            (generate the dataset if the DB is empty)
# 2) python train_verifier.py     (train verifier; keep test samples held out - see README)
set -e
python benchmark.py --systems baseline court_r1 court_r1_filter --buggy 200 --clean 200 --sleep 2
