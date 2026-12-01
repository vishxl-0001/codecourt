# CodeCourt Phase 2: how to run it

pip install -r requirements.txt          # adds scikit-learn, numpy, joblib

1. Build the dataset (no API calls):      python datagen.py --generate --combos 20
   Add real bugs by hand:                 python datagen.py --import-json my_samples.json
2. Run the benchmark (uses your API key, resumable, run it in batches / overnight):
   python benchmark.py --systems baseline court_r1 --limit 40 --sleep 2
   Ablations:  python benchmark.py --systems court_r0 court_r2 --limit 40 --sleep 2
   Repeats:    python benchmark.py --systems baseline court_r1 --repeat 3
3. Train the learned moderator:           python train_verifier.py
4. Start the app:                         python main.py
   Live reviews now show a "NN% confidence" tag on each issue.   Results page: http://localhost:8000/benchmark

Optional settings in config.py (defaults work without editing):
   VERIFIER_MODE = "annotate"   # "off" | "annotate" (confidence only) | "filter" (also drop low-confidence issues)
   VERIFIER_THRESHOLD = None    # None = use the threshold chosen during training

For a fair benchmark set  MODERATOR = PRIMARY  in config.py (same model everywhere).
Files: db.py (database) datagen.py (dataset) benchmark.py (runner) features.py + train_verifier.py + verifier.py (learned moderator) fixcheck.py (fix verification)
