# Anomaly-based IDS with machine learning

*[Versión en español](README.es.md)*

I built this project to answer one question: can a model trained only on normal traffic detect attacks it has never seen, and do it better than a few basic rules?

The short answer: **it can, but in my tests it only ties with the rules**. Here is how I did it, what went wrong along the way, and what it does not detect.

![Detection by attack](docs/recall_en.png)

## The data

I used two days of [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), a public dataset with network captures from a lab:

- **Monday**, with no attacks. The model learns from it.
- **Friday**, with port scans, a DDoS and a botnet. I evaluate on it.

I checked the captures before training, and not everything matched the documentation:

- The page does not say which time zone the attack times use. It is Halifax: the SYN scans appear in the capture at exactly the published minutes.
- Seven of the announced scan types (FIN, Xmas, NULL, ACK, list, idle and decoy) leave no scan traffic. I do not evaluate them.
- The botnet should end at 11:02, but the infected hosts keep calling the attacker until 17:01. I label it all day.

## From packets to numbers

I summarise each capture in a table. Each row is **one host during 30 seconds**, with 13 values that describe what it does:

| What it measures | Features |
|---|---|
| Activity | connections per second, packets and bytes per connection |
| Reach | distinct ports, distinct hosts, ports tried on a single host, distinct protocols |
| Failures | connections that get no answer, are rejected or start in an odd way |
| Type | share of traffic that is UDP |
| What it receives | connections received per second, hosts that contact it |

I made three important decisions:

- **IP addresses and port numbers stay out of the model.** If it saw them, it would learn which hosts are "bad" in that network, and it would be useless in any other.
- **I separate what a host starts from what it receives.** Otherwise, a web server answering many clients would look like it is scanning.
- **I drop public addresses that only receive.** They were 92% of Monday's rows, mostly visited websites, and they hid how the network behaves.

## The detectors

I compare three:

- **Isolation Forest**, the first one I tried. It isolates each row with random cuts, and odd rows end up alone sooner.
- **k-nearest neighbours (kNN)**, the main model. It measures how far each row is from the fifth most similar normal row.
- **Basic rules** on four values: ports tried on one host, failed connections, protocols and connections received.

To keep the comparison fair, all three set their limits from normal traffic, with the same target of 0.5% false alarms. The first 70% of Monday trains, and the rest sets the limits.

## Results

| Friday, 30-second windows | kNN | Isolation Forest | Rules |
|---|---|---|---|
| Scans and DDoS detected (128) | 81% | 26% | **82%** |
| Botnet detected (1,646) | 0% | 0% | 0% |
| False alarms (out of 11,050 normal) | **0.75%** | 0.76% | 0.76% |

**The Isolation Forest missed the DDoS.** It only cuts inside the range it saw in training. Monday's maximum was 38 connections received per second, so the 98 of the DDoS look no stranger to it than those 38. Changing its settings barely helped. That is why I added kNN: a distance does keep growing.

**kNN ties with the rules** without anyone telling it what a scan or a DDoS is. They do not fail on the same things, though: kNN sees some of the scans made while the firewall was on, and the rules see the IP protocol scan.

**Nothing detects the botnet.** Each infected host makes a small connection every 10 or 101 seconds. In 30 seconds there is nothing odd to see. What gives it away is the rhythm, and my features do not measure it.

## The test in GNS3

I also tried it outside the dataset, in my own GNS3 lab: one Kali attacking another, a MikroTik router, and the IDS as one more node, with port mirroring. I used the model just as Monday left it, without calibrating it for that network.

| Attack | Attacker detected by |
|---|---|
| `nmap -sS` | kNN, Isolation Forest and rules |
| `nmap -sT` and `nmap -sV`, one after the other | kNN, Isolation Forest and rules |
| `nmap -sU` | kNN, Isolation Forest and rules |
| `nmap -sO` | kNN and rules |
| SYN flood with `hping3` (about 360 packets per second) | kNN, Isolation Forest and rules |

![The lab attacks in the interface](docs/gns3.png)

All 12 alerts match the attacks, and there were none in the almost 40 minutes before them. It is a small test: little normal traffic, a single victim with no open services, and attacks similar to those in the dataset. It shows that it works on another network, not how accurate it is.

## What I learned

1. A model needs something simple to be compared with. Without the rules, 81% would look better than it is.
2. Check the data before trusting its labels.
3. An anomaly detector does not detect "any anomaly", only those that change what it measures.

## Limits

- **I chose kNN after seeing Friday's results.** It never trained on that day, but its figure may be optimistic. It still has to be tried on attacks I have not looked at.
- **It is a single network**, with 48 scan windows and one DDoS against a single victim. Read the percentages as a guide.
- **Some false alarms are not really false.** For scans I only label the attacker, and 23 of kNN's 83 false alarms are the victim while it was being attacked.
- **It cannot see** ARP or DNS poisoning, because it does not read ARP packets or the content of DNS answers.
- **It is not instant.** It analyses captures; the GNS3 node reads its own again every 5 seconds. It warns, but does not block.

## Use it

You need Python 3.10 or later.

```bash
git clone https://github.com/crismiltan/ML-based-IDS.git
cd ML-based-IDS
pip install .
```

**1. Calibrate** the included model with a capture of normal traffic from your network, because "normal" changes from one to another. It needs at least 200 rows, one per active host every 30 seconds.

```bash
ml-ids calibrate models/cicids2017_monday.joblib normal.pcap my_network.joblib
```

**2. Detect.** The alerts are printed as CSV, with one column per detector (`forest`, `knn` and `rules`):

```bash
ml-ids detect my_network.joblib capture.pcap
```

**3. Or use the graphical interface** (in Spanish). It takes a capture or a folder, and can refresh every 10 seconds while the capture is still growing, for example in a GNS3 lab:

```bash
pip install ".[gui]"
streamlit run src/app.py
```

![The interface with Friday's traffic](docs/interfaz.png)

**4. Or place it as a node in GNS3.** Build the image and add it to GNS3 as a Docker container, with one adapter and a `telnet` console:

```bash
docker build -t ml-ids -f gns3/Dockerfile .
```

The node has to receive a copy of the traffic, and GNS3's own Ethernet switch cannot provide it. Use **Open vSwitch** (the `gns3/openvswitch` image) with port mirroring. This command copies the traffic of every port to the IDS port, here `eth2`; `<switch>` is the container, which you can find with `docker ps`:

```bash
docker exec <switch> ovs-vsctl -- --id=@p get port eth2 -- --id=@m create mirror name=ids select-all=true output-port=@p -- set bridge br0 mirrors=@m
```

For a quick test, an **Ethernet hub** also works.

The node needs no IP address: it listens and prints the alerts on its console. It also keeps the capture (300 MB at most) in the project folder. To see it in the interface, give it the path that this command prints and turn on the refresh:

```bash
docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' <IDS node> | grep captures
```

Only use it on networks that are yours or that you have permission to test.

To train from scratch on your own traffic: `ml-ids train normal.pcap my_model.joblib`.

**About saved models:** they can run code when they are loaded, so only open the ones you trust. They also keep statistics of the traffic they were trained on, without addresses, so think twice before publishing one from a private network. The included one was saved with scikit-learn 1.10.0; if another version gives you trouble, train it again.

## Reproduce the results

Download the Monday and Friday captures (about 19 GB). I do not include them here.

```bash
pip install ".[plots]"
ml-ids-features Monday-WorkingHours.pcap monday.csv
ml-ids-features Friday-WorkingHours.pcap friday.csv --schedule configs/cicids2017_friday.json
ml-ids train monday.csv model.joblib
ml-ids-evaluate model.joblib friday.csv configs/cicids2017_friday.json
python scripts/plot_results.py model.joblib friday.csv configs/cicids2017_friday.json docs
```

## The code

| File | What it does |
|---|---|
| `pcap.py`, `decode.py` | read the capture packet by packet, without loading it all in memory |
| `features.py` | builds the table of 13 features |
| `labels.py` | marks Friday's attacks, only to evaluate |
| `detector.py` | holds the models, the rules and their limits |
| `evaluate.py` | compares the detectors |
| `cli.py` | groups the `train`, `calibrate`, `detect` and `watch` commands |
| `src/app.py` | shows the graphical interface |
| `gns3/` | builds the IDS node for GNS3 |

## Credits

Dataset: Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Code under the [MIT license](LICENSE).
