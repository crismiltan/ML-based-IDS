# Guía: cómo funciona este proyecto

Esta guía explica qué hace cada parte, por qué se hizo así y qué puedes probar para entenderlo por tu cuenta.

## La idea

Un escaneo de puertos es alguien que llama a muchas puertas de un equipo para ver cuáles están abiertas. Queremos detectarlo de dos formas y compararlas:

- **Reglas:** «si un equipo prueba más de N puertos, avisa». Las escribe una persona.
- **Modelo:** un algoritmo aprende cómo es el tráfico normal y avisa de lo que se aleja de él.

## 1. Los datos

Usamos dos días de CIC-IDS2017. El **lunes** solo tiene tráfico normal y sirve para entrenar. El **viernes** tiene escaneos y sirve para evaluar.

**Por qué separarlos.** Si evalúas con los mismos datos que usaste para entrenar o ajustar, el resultado sale mejor de lo que es. Se llama *fuga de datos*.

**Comprobaciones que hicimos:**

- El MD5 de cada archivo, para saber que la descarga no está dañada.
- La zona horaria. La web da las horas de los ataques, pero no la zona. Supusimos la de Halifax y lo confirmamos: el escaneo SYN aparece en la captura justo en los minutos publicados.
- Que los ataques existan de verdad. Siete tipos de escaneo anunciados no dejan tráfico de escaneo en la captura, así que no se evalúan.

**Código:** `pcap.py` lee el archivo paquete a paquete, sin cargarlo entero en memoria. `labels.py` marca qué tráfico es ataque según la hora y la IP.

## 2. De paquetes a características

Un modelo no entiende paquetes, necesita una tabla de números. Cada fila es **un equipo durante 30 segundos**, y cada columna describe su comportamiento:

| Característica | Qué mide | En un escaneo |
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

**Las IP no son una característica.** Si el modelo las viera, podría aprender «la IP 172.16.0.1 es mala», y eso no sirve en otra red. La IP solo se usa para agrupar y para etiquetar.

**Un detalle importante.** Un servidor web responde a cientos de clientes, cada uno en un puerto distinto. Parecería que está escaneando. Por eso solo contamos las conexiones que **inicia** cada equipo.

**Código:** `decode.py` lee las cabeceras y `features.py` calcula la tabla.

## 3. El modelo y las reglas

**Isolation Forest** hace cortes al azar en los datos hasta dejar cada fila sola. Una fila rara queda aislada con pocos cortes, y una normal necesita muchos. Cuantos menos cortes, más anómala.

**Las reglas** miran tres valores: puertos probados en un mismo equipo, conexiones fallidas y protocolos distintos.

**El umbral.** Los dos dan un número, y hay que decidir a partir de cuál se avisa. Un umbral bajo detecta más, pero da más falsas alarmas. Para que la comparación sea justa, ajustamos ambos con tráfico normal para la misma meta: un 0,5 % de falsas alarmas.

**Cómo se repartió el lunes.** El primer 70 % entrena el bosque y el 30 % final ajusta los umbrales. Se corta por tiempo y no al azar, porque en la realidad siempre se predice el futuro con datos del pasado.

**La ventana de 30 segundos** se eligió comparando 10, 30 y 60 segundos solo con el lunes. Elegirla mirando los ataques del viernes habría sido hacer trampa.

**Código:** `detector.py` contiene los dos detectores y `cli.py` los comandos.

## 4. Los resultados

| | Modelo | Reglas |
|---|---|---|
| Recall | 44 % | 54 % |
| Precisión | 14 % | 24 % |
| Falsas alarmas | 1,40 % | 0,93 % |

- **Recall:** de todas las ventanas con escaneo, cuántas se detectaron.
- **Precisión:** de todos los avisos, cuántos eran escaneos de verdad.
- **Falsas alarmas:** de todas las ventanas sin escaneo, cuántas dieron aviso.

**Por qué la precisión es tan baja si hay tan pocas falsas alarmas.** Hay 48 ventanas de escaneo entre unas 9.000 normales. Un 1 % de 9.000 son 90 avisos falsos, más que todos los escaneos juntos. Es un problema muy conocido en detección de intrusos y se llama *falacia de la tasa base*.

**Por qué ganan las reglas.** Un escaneo rápido prueba unos 1.000 puertos en 30 segundos y el tráfico normal nunca pasó de 11. Con una diferencia tan clara, basta un umbral. El Isolation Forest reparte su atención entre las 11 características, y probablemente una sola muy rara quede diluida. Es una hipótesis que no hemos comprobado.

**Lo que no detecta ninguno.** Con el cortafuegos activo solo se ven unos 5 puertos, algo que también hace el tráfico normal.

**La conclusión útil:** el aprendizaje automático no siempre es mejor. Conviene compararlo con algo sencillo antes de usarlo.

## Pruébalo tú

De más fácil a más difícil:

1. **Mira los datos.** Abre `viernes_30s.csv`, filtra por la etiqueta `sS` y compara esas filas con otras `benign`. ¿Qué columnas cambian más?
2. **Cambia el umbral.** Entrena con `--false-alarm-rate 0.01` y vuelve a evaluar. ¿Qué pasa con el recall y con la precisión?
3. **Lee una prueba.** En `tests/test_features.py`, busca `test_server_answering_clients_does_not_look_like_a_scanner`. ¿Qué error evita?
4. **Quita características.** Deja solo cuatro o cinco en `FEATURES` y entrena de nuevo. ¿Mejora el modelo? Si eliges mirando el viernes, ¿puedes fiarte del resultado?
5. **Añade una regla** en `rule_values`, dentro de `detector.py`.

## Preguntas que te pueden hacer

- ¿Por qué entrenaste solo con tráfico normal?
- ¿Cómo sabes que la comparación es justa?
- ¿Por qué no usas las IP?
- ¿Qué harías para detectar un escaneo lento?
- ¿Funcionaría en otra red? (Respuesta honesta: no se ha medido. Por eso existe el comando `calibrate`.)
