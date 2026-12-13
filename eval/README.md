# Evaluating the detector

    node eval/evaluate.js eval/sample.csv                       # smoke test of the harness
    node eval/evaluate.js my-data.csv --threshold 60 --top 25
    node eval/evaluate.js --benign benign.txt --phish phish.txt  # one URL per line

It scores every URL with the real `detector.js` and reports, for each score threshold: recall, false-positive rate,
precision, and **false alarms per 1,000 benign links**. It also shows which rules fire on phishing versus benign URLs,
and lists the worst false positives and misses so you know what to fix.

Thresholds that matter in the product: **30+** gets an outline, **60+** stops a click or shows a full-page warning.

## `sample.csv` is not evidence
It was written by the detector's author, partly while knowing its weak spots. It exists to exercise the harness and
to guard against regressions. Do not quote its numbers as accuracy.

## Getting real data
- **Benign:** the false-alarm rate is only meaningful on URLs that look like real browsing, meaning links with paths,
  subdomains, regional domains, login pages and CDNs. A list of top homepages (for example the Tranco list) is a
  start but understates the risk. Better: export link `href`s from pages you actually visit.
- **Phishing:** feeds such as OpenPhish and PhishTank. Check each one's licence and terms first.
- **Split it.** Tune on one half and report on a held-out half, or you are measuring how well you memorised your rules.
- **Mind the base rate.** In real browsing almost every link is benign. A 1% false-positive rate is 10 false alarms per
  1,000 links, which users notice immediately, and precision in the wild is far lower than on a balanced file.
  Optimise the false-alarms column first.
- Heuristics cannot see phishing on a clean-looking, brand-free domain (see the misses list). That is what the
  blocklist and domain-age checks are for.
