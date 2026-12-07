# Hand labeling of the field sample

Tools for checking the field study's 60 labeled alert groups by hand, blind to the
LLM labels, and for measuring agreement.

1. Build the page from the private sample file (it names the scanned repositories,
   so keep the page out of this repository until any real bugs are disclosed):

       python make_label_page.py --sample sample.json --out hand_label.html

2. Open `hand_label.html` in a browser. Items appear in a fixed shuffled order with
   no stratum, detector or existing label. Each links to the file at the scanned
   commit. Keys: `1`-`6` pick a label, arrows or `n`/`p` move. Answers are saved in
   that browser; use **Export JSON** when done. Two reviewers should each label
   separately before discussing anything.

3. Compare:

       python agreement.py --llm labels1.json labels2.json labels3.json \
           --human hand_labels_A.json hand_labels_B.json --show-disagreements

   This reports, for each reviewer, precision with a Wilson 95% interval, and raw
   agreement and Cohen's kappa with the LLM labels (five categories, and real bug vs.
   false positive), with a confusion matrix; with two reviewers, the same between
   them. Items marked "unsure" are excluded from agreement and counted separately.
