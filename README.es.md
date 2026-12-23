# IDS basado en anomalías con machine learning

*[English version](README.md)*

He hecho este proyecto para responder a una pregunta: ¿puede un modelo entrenado solo con tráfico normal detectar ataques que nunca ha visto, y hacerlo mejor que unas reglas básicas?

La respuesta corta: **puede, pero en mis pruebas empata con las reglas**. Aquí cuento cómo lo hice, qué falló por el camino y qué no detecta.

![Detección por ataque](docs/recall_es.png)

## Los datos

Usé dos días de [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), un dataset público con capturas de red de un laboratorio:

- **Lunes**, sin ataques. Con él aprende el modelo.
- **Viernes**, con escaneos de puertos, un DDoS y una botnet. Con él lo evalúo.

Antes de entrenar comprobé las capturas, y no todo coincidía con la documentación:

- La web no dice en qué zona horaria están los ataques. Es la de Halifax: los escaneos SYN aparecen en la captura justo en los minutos publicados.
- Siete tipos de escaneo anunciados (FIN, Xmas, NULL, ACK, list, idle y con señuelos) no dejan tráfico de escaneo. No los evalúo.
- La botnet debería acabar a las 11:02, pero los equipos infectados siguen llamando al atacante hasta las 17:01. La etiqueto todo el día.

## De paquetes a números

Resumo cada captura en una tabla. Cada fila es **un equipo durante 30 segundos**, con 13 valores que describen lo que hace:

| Qué mide | Características |
|---|---|
| Actividad | conexiones por segundo, paquetes y bytes por conexión |
| Alcance | puertos distintos, equipos distintos, puertos probados en un mismo equipo, protocolos distintos |
| Fallos | conexiones sin respuesta, rechazadas o que empiezan de forma rara |
| Tipo | parte del tráfico que es UDP |
| Lo que recibe | conexiones recibidas por segundo, equipos que lo contactan |

Tomé tres decisiones importantes:

- **Las IP y los números de puerto no entran en el modelo.** Si los viera, aprendería qué equipos son «malos» en esa red, y no serviría en ninguna otra.
- **Separo lo que un equipo inicia de lo que recibe.** Si no, un servidor web que responde a muchos clientes parecería estar escaneando.
- **Descarto las IP públicas que solo reciben.** Eran el 92 % de las filas del lunes, casi todas webs visitadas, y tapaban el comportamiento de la red.

## Los detectores

Comparo tres:

- **Isolation Forest**, el primero que probé. Aísla cada fila con cortes al azar, y las raras quedan solas antes.
- **k vecinos más cercanos (kNN)**, el modelo principal. Mide la distancia de cada fila a la quinta fila normal más parecida.
- **Reglas básicas**, sobre cuatro valores: puertos probados en un equipo, conexiones fallidas, protocolos y conexiones recibidas.

Para que la comparación sea justa, los tres ajustan sus límites con tráfico normal y con la misma meta: un 0,5 % de falsas alarmas. El primer 70 % del lunes entrena y el resto fija los límites.

## Los resultados

| Viernes, ventanas de 30 segundos | kNN | Isolation Forest | Reglas |
|---|---|---|---|
| Escaneos y DDoS detectados (128) | 81 % | 26 % | **82 %** |
| Botnet detectada (1.646) | 0 % | 0 % | 0 % |
| Falsas alarmas (de 11.050 normales) | **0,75 %** | 0,76 % | 0,76 % |

**El Isolation Forest no vio el DDoS.** Solo hace cortes dentro del rango que conoció al entrenar. El lunes, el máximo fue de 38 conexiones recibidas por segundo, así que las 98 del DDoS no le parecen más raras que esas 38. Cambiar sus ajustes apenas ayudó. Por eso añadí kNN: la distancia sí sigue creciendo.

**kNN empata con las reglas** sin que nadie le diga qué es un escaneo o un DDoS. Pero no fallan en lo mismo: kNN ve parte de los escaneos hechos con el cortafuegos activo, y las reglas ven el escaneo de protocolos IP.

**Nadie detecta la botnet.** Cada equipo infectado hace una conexión pequeña cada 10 o 101 segundos. En 30 segundos no hay nada raro que ver. Lo que la delata es el ritmo, y mis características no lo miden.

## La prueba en GNS3

También lo probé fuera del dataset, en un laboratorio mío de GNS3: un Kali que ataca a otro, un router MikroTik y el IDS como un nodo más, con port mirroring. Usé el modelo tal como salió del lunes, sin calibrarlo para esa red.

| Ataque | Atacante detectado por |
|---|---|
| `nmap -sS` | kNN, Isolation Forest y reglas |
| `nmap -sT` y `nmap -sV`, seguidos | kNN, Isolation Forest y reglas |
| `nmap -sU` | kNN, Isolation Forest y reglas |
| `nmap -sO` | kNN y reglas |
| Inundación SYN con `hping3` (unos 360 paquetes por segundo) | kNN, Isolation Forest y reglas |

![Los ataques del laboratorio en la interfaz](docs/gns3.png)

Los 12 avisos coinciden con los ataques, y no hubo ninguno en los casi 40 minutos anteriores. Es una prueba pequeña: poco tráfico normal, una sola víctima sin servicios abiertos y ataques parecidos a los del dataset. Demuestra que funciona en otra red, no cuánto acierta.

## Qué he aprendido

1. Un modelo necesita una referencia sencilla con la que compararse. Sin las reglas, un 81 % parecería mejor de lo que es.
2. Hay que revisar los datos antes de fiarse de sus etiquetas.
3. Un detector de anomalías no detecta «cualquier anomalía», solo las que cambian lo que mide.

## Límites

- **Elegí kNN después de ver los resultados del viernes.** Nunca entrenó con ese día, pero su cifra puede ser optimista. Falta probarlo con ataques que no haya mirado.
- **Es una sola red**, con 48 ventanas de escaneo y un DDoS contra una única víctima. Los porcentajes son orientativos.
- **Algunas falsas alarmas no lo son del todo.** En los escaneos solo etiqueto al atacante, y 23 de las 83 falsas alarmas de kNN son la víctima mientras la atacaban.
- **No puede ver** ARP poisoning ni DNS poisoning, porque no lee paquetes ARP ni el contenido de las respuestas DNS.
- **No es instantáneo.** Analiza capturas; el nodo de GNS3 relee la suya cada 5 segundos. Avisa, pero no bloquea.

## Cómo usarlo

Necesitas Python 3.10 o posterior.

```bash
git clone https://github.com/crismiltan/ML-based-IDS.git
cd ML-based-IDS
pip install .
```

**1. Calibra** el modelo incluido con una captura de tráfico normal de tu red, porque lo «normal» cambia de una a otra. Hacen falta al menos 200 filas, una por equipo activo cada 30 segundos.

```bash
ml-ids calibrate models/cicids2017_monday.joblib normal.pcap mi_red.joblib
```

**2. Detecta.** Los avisos salen en formato CSV, con una columna por detector (`forest`, `knn` y `rules`):

```bash
ml-ids detect mi_red.joblib captura.pcap
```

**3. O usa la interfaz gráfica.** Acepta una captura o una carpeta, y puede actualizarse cada 10 segundos mientras la captura sigue creciendo, por ejemplo en un laboratorio de GNS3:

```bash
pip install ".[gui]"
streamlit run src/app.py
```

![Interfaz con el tráfico del viernes](docs/interfaz.png)

**4. O ponlo como un nodo en GNS3.** Crea la imagen y añádela en GNS3 como contenedor Docker, con un adaptador y consola `telnet`:

```bash
docker build -t ml-ids -f gns3/Dockerfile .
```

El nodo tiene que recibir una copia del tráfico, y el Ethernet switch de GNS3 no puede dársela. Usa **Open vSwitch** (la imagen `gns3/openvswitch`) con port mirroring. Este comando copia el tráfico de todos los puertos al del IDS, aquí `eth2`; `<switch>` es el contenedor, que puedes ver con `docker ps`:

```bash
docker exec <switch> ovs-vsctl -- --id=@p get port eth2 -- --id=@m create mirror name=ids select-all=true output-port=@p -- set bridge br0 mirrors=@m
```

Si solo quieres una prueba rápida, un **Ethernet hub** también sirve.

El nodo no necesita IP: escucha, y escribe los avisos en su consola. También guarda la captura (300 MB como mucho) en la carpeta del proyecto. Para verla en la interfaz, dale la ruta que muestra este comando y activa la actualización:

```bash
docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' <nodo IDS> | grep captures
```

Úsalo solo en redes tuyas o con permiso.

Para entrenar desde cero con tu tráfico: `ml-ids train normal.pcap mi_modelo.joblib`.

**Sobre los modelos guardados:** pueden ejecutar código al abrirse, así que usa solo los de confianza. También guardan estadísticas del tráfico con el que se entrenaron, sin IP, así que piénsalo antes de publicar uno de una red privada. El incluido se guardó con scikit-learn 1.10.0; si otra versión da problemas, entrénalo de nuevo.

## Cómo reproducir los resultados

Descarga las capturas del lunes y del viernes (unos 19 GB). No las incluyo aquí.

```bash
pip install ".[plots]"
ml-ids-features Monday-WorkingHours.pcap lunes.csv
ml-ids-features Friday-WorkingHours.pcap viernes.csv --schedule configs/cicids2017_friday.json
ml-ids train lunes.csv modelo.joblib
ml-ids-evaluate modelo.joblib viernes.csv configs/cicids2017_friday.json
python scripts/plot_results.py modelo.joblib viernes.csv configs/cicids2017_friday.json docs
```

## El código

| Archivo | Qué hace |
|---|---|
| `pcap.py`, `decode.py` | leen la captura paquete a paquete, sin cargarla entera en memoria |
| `features.py` | crea la tabla de 13 características |
| `labels.py` | marca los ataques del viernes, solo para evaluar |
| `detector.py` | contiene los modelos, las reglas y sus límites |
| `evaluate.py` | compara los detectores |
| `cli.py` | reúne los comandos `train`, `calibrate`, `detect` y `watch` |
| `src/app.py` | muestra la interfaz gráfica |
| `gns3/` | crea el nodo IDS para GNS3 |

## Créditos

Dataset: Iman Sharafaldin, Arash Habibi Lashkari y Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Código con [licencia MIT](LICENSE).
