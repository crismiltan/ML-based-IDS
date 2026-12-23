# ML-based IDS

An anomaly-based intrusion detection system for network captures (`.pcap`, `.pcapng`). It learns what normal traffic looks like, without seeing any attack, and warns about what does not fit.

It compares three detectors:

- **k-nearest neighbours (kNN)**, the main model: how far a host's behaviour is from the most similar normal behaviour.
- **Isolation Forest**, the first model tried.
- **Basic rules**, such as "too many ports tried on one host".

None of them uses IP addresses or port numbers as inputs. They only see behaviour, so you can use them on your own network after a short calibration.

![Detection by attack](docs/recall_en.png)

| CIC-IDS2017, Friday, 30-second windows | kNN | Isolation Forest | Basic rules |
|---|---|---|---|
| Scan and DDoS windows detected (128) | 81% | 26% | **82%** |
| Botnet windows detected (1,646) | 0% | 0% | 0% |
| False alarm rate | **0.75%** | 0.76% | 0.76% |

- **kNN matches the rules** without anyone telling it what a scan or a DDoS is.
- **The Isolation Forest misses the DDoS.** It only cuts inside the range it saw in training, so 98 connections per second look no stranger to it than Monday's maximum of 38. The distance that kNN measures does keep growing.
- **Nothing detects the botnet.** Infected hosts make a small, ordinary connection every 10 or 101 seconds. In 30 seconds there is nothing odd to see.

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

There is one column per detector: `forest`, `knn` and `rules`.

To train from scratch on your own traffic, use `ml-ids train normal.pcap my_model.joblib`.

Model files can run code when they are loaded, so only open files you trust. They also contain statistics of the traffic used in training, without addresses, so think twice before publishing one made from a private network. The included model was saved with scikit-learn 1.10.0. If another version gives you a warning or an error, train it again.

## How it works

1. `pcap.py` and `decode.py` read the capture packet by packet.
2. `features.py` groups the packets by host and 30-second window, and computes 13 values, such as distinct ports, unanswered connections and connections received. Public addresses that only receive are left out, unless you use `--all-hosts`.
3. `detector.py` trains the models and sets every threshold, using normal traffic only and the same target of 0.5% false alarms.
4. `evaluate.py` compares them on labelled traffic.

There is a longer explanation in Spanish in [docs/guia.md](docs/guia.md).

## Reproduce the results

Get the Monday and Friday captures of [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (about 19 GB). They are not included here.

```bash
pip install ".[plots]"
ml-ids-features Monday-WorkingHours.pcap monday.csv
ml-ids-features Friday-WorkingHours.pcap friday.csv --schedule configs/cicids2017_friday.json
ml-ids train monday.csv model.joblib
ml-ids-evaluate model.joblib friday.csv configs/cicids2017_friday.json
python scripts/plot_results.py model.joblib friday.csv configs/cicids2017_friday.json docs
```

## Limits

- **kNN was chosen after seeing Friday.** The Isolation Forest came first, and kNN replaced it because it did better on this same Friday. The detectors never trained on Friday, but the comparison is optimistic for kNN until it is tried on attacks nobody has looked at.
- **It does not detect every attack.** It only sees what leaves a mark in its 13 values. Besides the botnet, it cannot see ARP or DNS poisoning.
- **Few examples.** There are 48 scan windows and one DDoS, against a single victim. Read the percentages as a guide.
- **Some false alarms are not really false.** Scans only label the attacker. 23 of the 83 false alarms of kNN are the victim while it was being attacked.
- **One network.** The results come from one dataset. How well it works on other networks has not been measured.
- **Missing scans.** The FIN, Xmas, NULL, ACK, list, idle and decoy scans that the dataset announces leave no scan traffic in the capture, so they are not evaluated.
- **Botnet labels.** The dataset page says it ran from 10:02 to 11:02, but in the capture the infected hosts keep calling the attacker until 17:01. We label them all day.
- **Offline only.** It reads saved captures, not live traffic.

## Credits

Dataset: Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Code under the [MIT license](LICENSE).
