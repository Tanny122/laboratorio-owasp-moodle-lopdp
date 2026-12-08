import subprocess
import threading
import time
import re
import os
import statistics

# ================= CONFIGURACIÓN =================
REPETICIONES = 5
PETICIONES = 200
CONCURRENCIA = 10
HOST_HEADER = "Host: portal.universidad.edu.ec"

# Ejecuta ab dentro de un contenedor efímero httpd:2.4-alpine apuntando al host de Windows
AB_DOCKER_PREFIX = [
    "docker", "run", "--rm", "httpd:2.4-alpine", "ab"
]

ESCENARIOS = [
    {
        "codigo": "E1",
        "nombre": "Escenario 1: Linea base sin proxy (moodle HTTP:8081)",
        "url": "http://host.docker.internal:8081/",
        "contenedores": ["laboratorio-owasp-moodle-1", "laboratorio-owasp-mariadb-1"]
    },
    {
        "codigo": "E2",
        "nombre": "Escenario 2: Proxy inverso HTTP (nginx-secure-1 HTTP:8088)",
        "url": "http://host.docker.internal:8088/",
        "contenedores": ["nginx-secure-1", "laboratorio-owasp-moodle-1"]
    },
    {
        "codigo": "E3",
        "nombre": "Escenario 3: Proxy inverso HTTPS/TLS 1.3 (nginx-secure-1 HTTPS:443)",
        "url": "https://host.docker.internal/",
        "contenedores": ["nginx-secure-1", "laboratorio-owasp-moodle-1"]
    }
]
# =================================================

os.makedirs("evidencias_ab", exist_ok=True)

def muestrear_recursos(contenedores, stop_event, muestras):
    while not stop_event.is_set():
        cmd = ["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}"] + contenedores
        res = subprocess.run(cmd, capture_output=True, text=True)
        for linea in res.stdout.strip().splitlines():
            partes = linea.split("|")
            if len(partes) == 3:
                nombre, cpu_s, mem_s = partes
                try:
                    cpu = float(cpu_s.replace("%", "").strip())
                    mem_usada = mem_s.split("/")[0].strip()
                    if "GiB" in mem_usada:
                        ram = float(mem_usada.replace("GiB", "")) * 1024.0
                    else:
                        ram = float(re.sub(r"[^\d.]", "", mem_usada))
                    muestras[nombre]["cpu"].append(cpu)
                    muestras[nombre]["ram"].append(ram)
                except ValueError:
                    pass
        time.sleep(0.2)

def ejecutar_corrida(escenario, run_idx, es_warmup=False):
    etiqueta = "warmup" if es_warmup else f"run{run_idx}"
    log_file = f"evidencias_ab/{escenario['codigo']}_{etiqueta}.txt"

    muestras = {c: {"cpu": [], "ram": []} for c in escenario["contenedores"]}
    stop_event = threading.Event()
    hilo_stats = threading.Thread(target=muestrear_recursos, args=(escenario["contenedores"], stop_event, muestras))

    cmd = AB_DOCKER_PREFIX + [
        "-n", str(PETICIONES), "-c", str(CONCURRENCIA), "-k", "-H", HOST_HEADER, escenario["url"]
    ]

    hilo_stats.start()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    stop_event.set()
    hilo_stats.join()

    for c in escenario["contenedores"]:
        if not muestras[c]["cpu"]:
            muestrear_recursos([c], threading.Event(), muestras)

    with open(log_file, "w", encoding="utf-8") as f:
        f.write(proc.stdout)
        if proc.stderr:
            f.write("\n--- STDERR ---\n" + proc.stderr)

    m_tpr = re.search(r"Time per request:\s+([\d.]+)\s+\[ms\]\s+\(mean\)", proc.stdout)
    m_conn = re.search(r"Connect:\s+[\d.]+\s+([\d.]+)", proc.stdout)
    m_fail = re.search(r"Failed requests:\s+(\d+)", proc.stdout)
    m_rps = re.search(r"Requests per second:\s+([\d.]+)", proc.stdout)
    m_p50 = re.search(r"50%\s+(\d+)", proc.stdout)
    m_p95 = re.search(r"95%\s+(\d+)", proc.stdout)
    m_p99 = re.search(r"99%\s+(\d+)", proc.stdout)

    if not m_tpr:
        raise RuntimeError(f"Fallo en {escenario['url']}. Revisa {log_file}:\n{proc.stderr}")

    c_principal = escenario["contenedores"][0]
    cpu_max = max(muestras[c_principal]["cpu"]) if muestras[c_principal]["cpu"] else 0.0
    ram_med = statistics.mean(muestras[c_principal]["ram"]) if muestras[c_principal]["ram"] else 0.0

    return {
        "connect": float(m_conn.group(1)) if m_conn else 0.0,
        "tpr": float(m_tpr.group(1)),
        "p50": float(m_p50.group(1)) if m_p50 else 0.0,
        "p95": float(m_p95.group(1)) if m_p95 else 0.0,
        "p99": float(m_p99.group(1)) if m_p99 else 0.0,
        "rps": float(m_rps.group(1)) if m_rps else 0.0,
        "failed": int(m_fail.group(1)) if m_fail else -1,
        "cpu": cpu_max,
        "ram": ram_med
    }

def media_de(lista):
    m = statistics.mean(lista)
    sd = statistics.stdev(lista) if len(lista) > 1 else 0.0
    return f"{m:.2f} ± {sd:.2f}"

print("Descargando/verificando imagen httpd:2.4-alpine para Apache Benchmark...")
subprocess.run(["docker", "pull", "httpd:2.4-alpine"], check=True)

reporte = []
reporte.append("RESULTADOS EXPERIMENTALES (n = 5 repeticiones, 200 peticiones, c = 10)\n" + "="*72 + "\n")

for esc in ESCENARIOS:
    print(f"\n>>> Ejecutando {esc['nombre']}...")
    ejecutar_corrida(esc, 0, es_warmup=True)
    time.sleep(2)

    runs = []
    for i in range(1, REPETICIONES + 1):
        r = ejecutar_corrida(esc, i)
        runs.append(r)
        print(f"  [Run {i}/5] Connect={r['connect']}ms | TPR={r['tpr']}ms | "
              f"p50={r['p50']}ms | p95={r['p95']}ms | p99={r['p99']}ms | "
              f"CPU={r['cpu']:.2f}% | RAM={r['ram']:.1f}MiB | Fallos={r['failed']}")
        time.sleep(3)

    bloque = (
        f"\n{esc['nombre']}\n"
        f"  - Connect (ms):              {media_de([x['connect'] for x in runs])}\n"
        f"  - Tiempo/peticion (ms):      {media_de([x['tpr'] for x in runs])}\n"
        f"  - Percentil p50 (ms):        {media_de([x['p50'] for x in runs])}\n"
        f"  - Percentil p95 (ms):        {media_de([x['p95'] for x in runs])}\n"
        f"  - Percentil p99 (ms):        {media_de([x['p99'] for x in runs])}\n"
        f"  - Tasa (req/s):              {media_de([x['rps'] for x in runs])}\n"
        f"  - CPU pico contenedor (%):   {media_de([x['cpu'] for x in runs])}\n"
        f"  - RAM media contenedor (MiB):{media_de([x['ram'] for x in runs])}\n"
        f"  - Fallos acumulados (5 runs):{sum(x['failed'] for x in runs)} / {PETICIONES * REPETICIONES}\n"
    )
    print(bloque)
    reporte.append(bloque)

with open("evidencias_ab/resumen_experimento.txt", "w", encoding="utf-8") as f:
    f.writelines(reporte)

print("Listo. Revisa 'evidencias_ab/resumen_experimento.txt' y los 15 logs individuales.")