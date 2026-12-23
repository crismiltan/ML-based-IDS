# Guía: cómo funciona este proyecto

Esta guía explica qué hace cada parte, por qué se hizo así y qué puedes probar para entenderlo por tu cuenta.

## La idea

Un IDS de anomalías aprende cómo es el tráfico normal y avisa de lo que no encaja, sin que nadie le describa los ataques. Aquí comparamos tres detectores:

- **kNN**, el modelo principal.
- **Isolation Forest**, el primero que probamos.
- **Reglas**, que escribe una persona: «si un equipo prueba más de N puertos, avisa».

## 1. Los datos

Usamos dos días de CIC-IDS2017. El **lunes** solo tiene tráfico normal y sirve para entrenar. El **viernes** tiene escaneos, un DDoS y una botnet, y sirve para evaluar.

**Por qué separarlos.** Si evalúas con los mismos datos que usaste para entrenar o ajustar, el resultado sale mejor de lo que es. Se llama *fuga de datos*.

**Comprobaciones que hicimos:**

- El MD5 de cada archivo, para saber que la descarga no está dañada.
- La zona horaria. La web da las horas de los ataques, pero no la zona. Supusimos la de Halifax y lo confirmamos: el escaneo SYN aparece en la captura justo en los minutos publicados.
- Hasta cuándo dura cada ataque. La web dice que la botnet acaba a las 11:02, pero en la captura sigue hasta las 17:01.
- Que los ataques existan de verdad. Siete tipos de escaneo anunciados no dejan tráfico de escaneo en la captura, así que no se evalúan.

**Código:** `pcap.py` lee el archivo paquete a paquete, sin cargarlo entero en memoria. `labels.py` marca qué tráfico es ataque según la hora y la IP.

## 2. De paquetes a características

Un modelo no entiende paquetes, necesita una tabla de números. Cada fila es **un equipo durante 30 segundos**, y cada columna describe su comportamiento:

| Característica | Qué mide | En un ataque |
|---|---|---|
| `flows_per_second` | conexiones por segundo | suele subir |
| `distinct_ports` | puertos distintos | sube mucho |
| `distinct_hosts` | equipos contactados | baja si hay una sola víctima |
| `max_ports_per_host` | puertos probados en un mismo equipo | sube mucho |
| `distinct_protocols` | protocolos distintos | sube en el escaneo de protocolos |
| `unanswered_ratio` | conexiones sin respuesta | sube si los puertos están filtrados |
| `reset_ratio` | conexiones rechazadas (RST) | sube si los puertos están cerrados |
| `odd_start_ratio` | conexiones TCP que no empiezan con SYN | sube en FIN, NULL y Xmas |
| `udp_ratio` | parte del tráfico que es UDP | sube en el escaneo UDP |
| `packets_per_flow` | paquetes por conexión | baja |
| `bytes_per_flow` | bytes por conexión | baja |
| `received_per_second` | conexiones que recibe | sube mucho en la víctima de un DoS |
| `distinct_sources` | equipos que lo contactan | sube en un DDoS con muchas IP |

**Las IP no son una característica.** Si el modelo las viera, podría aprender «la IP 172.16.0.1 es mala», y eso no sirve en otra red. La IP solo se usa para agrupar y para etiquetar.

**Un detalle importante.** Un servidor web responde a cientos de clientes, cada uno en un puerto distinto. Parecería que está escaneando. Por eso medimos por separado las conexiones que **inicia** cada equipo y las que **recibe**.

**Qué equipos tienen fila.** Todos los que inician conexiones y los de IP privada que solo reciben. Las IP públicas que solo reciben se quitan, porque casi todas son webs que alguien visitó y eran el 92 % de las filas.

**Código:** `decode.py` lee las cabeceras y `features.py` calcula la tabla.

## 3. Los detectores

**kNN** guarda las filas normales del lunes. Para cada fila nueva busca las más parecidas y mide la distancia a la quinta. Cuanto más lejos, más anómala. Antes pone las 13 columnas en la misma escala, porque si no los bytes pesarían mucho más que los puertos.

**Isolation Forest** hace cortes al azar hasta dejar cada fila sola. Una fila rara queda aislada con pocos cortes.

**Las reglas** miran cuatro valores: puertos probados en un mismo equipo, conexiones fallidas, protocolos distintos y conexiones recibidas.

**El umbral.** Cada detector da un número, y hay que decidir a partir de cuál se avisa. Los ajustamos todos con tráfico normal para la misma meta: un 0,5 % de falsas alarmas.

**Cómo se repartió el lunes.** El primer 70 % entrena y el 30 % final ajusta los umbrales. Se corta por tiempo y no al azar, porque en la realidad siempre se predice el futuro con datos del pasado.

**La ventana de 30 segundos** se eligió comparando 10, 30 y 60 segundos solo con el lunes.

**Código:** `detector.py` contiene los detectores y `cli.py` los comandos.

## 4. Los resultados

| | kNN | Isolation Forest | Reglas |
|---|---|---|---|
| Escaneos y DDoS detectados | 81 % | 26 % | 82 % |
| Botnet detectada | 0 % | 0 % | 0 % |
| Falsas alarmas | 0,75 % | 0,76 % | 0,76 % |

**Por qué falla el Isolation Forest.** Solo corta dentro del rango que vio al entrenar. El lunes, el máximo fue de 38 conexiones recibidas por segundo. Para él, las 98 del DDoS no son más raras que esas 38. La distancia de kNN, en cambio, sigue creciendo.

**Por qué nadie ve la botnet.** Cada equipo infectado hace una conexión pequeña cada 10 o 101 segundos. En 30 segundos no hay nada raro. Lo que la delata es el ritmo durante muchos minutos, y nuestras características no lo miden.

**Una advertencia sobre kNN.** Lo elegimos después de ver los resultados del viernes. Nunca entrenó con ese día, pero su ventaja puede ser algo optimista. Para confirmarla haría falta otro día con ataques que no hayamos mirado.

**Falsas alarmas que no lo son del todo.** En los escaneos solo etiquetamos al atacante. De las 83 falsas alarmas de kNN, 23 son la víctima mientras la atacaban.

## Pruébalo tú

De más fácil a más difícil:

1. **Mira los datos.** Abre `viernes_v3.csv`, filtra por la etiqueta `sS` y compara esas filas con otras `benign`. ¿Qué columnas cambian más?
2. **Cambia el umbral.** Entrena con `--false-alarm-rate 0.01` y vuelve a evaluar. ¿Qué pasa con el recall y con la precisión?
3. **Lee una prueba.** En `tests/test_features.py`, busca `test_server_answering_clients_does_not_look_like_a_scanner`. ¿Qué error evita?
4. **Cambia `NEIGHBOURS`** en `detector.py` y entrena de nuevo. ¿Mejora kNN? Si eliges mirando el viernes, ¿puedes fiarte del resultado?
5. **Añade una regla** en `rule_values`, dentro de `detector.py`.

## Preguntas que te pueden hacer

- ¿Por qué entrenaste solo con tráfico normal?
- ¿Cómo sabes que la comparación es justa?
- ¿Por qué no usas las IP?
- ¿Por qué falla el Isolation Forest con el DDoS?
- ¿Qué harías para detectar la botnet o un escaneo lento?
- ¿Funcionaría en otra red? (Respuesta honesta: no se ha medido. Por eso existe el comando `calibrate`.)
