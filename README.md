# ML-based IDS

Detects port scans in network captures (`.pcap`, `.pcapng`) in two ways, and compares them:

- **Isolation Forest** (scikit-learn), trained only on normal traffic.
- **Basic rules**, such as "too many ports tried on one host".

Neither uses IP addresses or port numbers as inputs. They only see behaviour, so you can use them on your own network after a short calibration.

**Result: on CIC-IDS2017, the basic rules beat the model.**

![Recall by scan type](docs/recall_en.png)

| 30-second windows, Friday capture | Isolation Forest | Basic rules |
|---|---|---|
| Scan windows detected (48 in total) | 44% | **54%** |
| False alarm rate | 1.40% | **0.93%** |
| Precision | 14% | **24%** |

Fast scans try about 1,000 ports in 30 seconds. Normal traffic on Monday never went over 11, so one threshold is enough. Scans made while the firewall was on show only a handful of ports, and both methods miss them.

![Ports tried per scan type](docs/ports_en.png)

## Use it

Python 3.10 or later:

```bash
git clone https://github.com/crismiltan/ML-based-IDS.git
cd ML-based-IDS
pip install .
```

**1. Calibrate** the included model with a capture of normal traffic from your network. It needs at least 200 rows, one per active host every 30 seconds.

```bash
ml-ids calibrate models/cicids2017_monday.joblib normal.pcap my_network.joblib
```

**2. Detect.** The alerts are printed as CSV:

```bash
ml-ids detect my_network.joblib capture.pcap
```

To train from scratch on your own traffic, use `ml-ids train normal.pcap my_model.joblib`.

Model files can run code when they are loaded, so only open files you trust. The included model was saved with scikit-learn 1.10.0. If another version gives you a warning or an error, train it again.

## How it works

1. `pcap.py` and `decode.py` read the capture packet by packet.
2. `features.py` groups the packets by source host and 30-second window, and computes 11 values, such as distinct ports, unanswered connections and packets per flow. Only the connections that a host starts count towards its row.
3. `detector.py` trains the forest and sets both sets of thresholds, using normal traffic only and the same target of 0.5% false alarms.
4. `evaluate.py` compares both on labelled traffic.

There is a longer explanation in Spanish in [docs/guia.md](docs/guia.md).

## Reproduce the results

Get the Monday and Friday captures of [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (about 19 GB). They are not included here.

```bash
pip install ".[plots]"
ml-ids-features Monday-WorkingHours.pcap monday.csv
ml-ids-features Friday-WorkingHours.pcap friday.csv --schedule configs/cicids2017_friday.json
ml-ids train monday.csv model.joblib
ml-ids-evaluate model.joblib friday.csv configs/cicids2017_friday.json
python scripts/plot_results.py model.joblib monday.csv friday.csv configs/cicids2017_friday.json docs
```

## Limits

- **Few examples.** There are only 48 scan windows, all from one attacker and one victim. Read the percentages as a guide.
- **One network.** The results come from one dataset. How well it works on other networks has not been measured.
- **Missing scans.** The FIN, Xmas, NULL, ACK, list, idle and decoy scans that the dataset announces leave no scan traffic in the capture, so they are not evaluated.
- **Not evaluated:** the botnet and DDoS periods of that Friday are left out, because they are not scans.
- **Offline only.** It reads saved captures, not live traffic.

## Credits

Dataset: Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Code under the [MIT license](LICENSE).
