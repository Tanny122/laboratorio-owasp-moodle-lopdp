# Endurecimiento Perimetral de Portales Universitarios Moodle (OWASP & LOPDP)

Repositorio de artefactos reproducibles y evidencias empíricas asociadas al estudio de seguridad perimetral mediante proxy inverso Nginx, TLS 1.3 y cabeceras HTTP de defensa en profundidad.

## Estructura del repositorio
- `docker-compose.yml`: Orquestación aislada de servicios (`nginx-secure`, `moodle`, `mariadb`).
- `nginx.conf`: Configuración de terminación TLS 1.3, redirección `301` y cabeceras HTTP (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
- `run_benchmark.py`: Script automatizado para pruebas de rendimiento comparativas ($n=5$ repeticiones por escenario).
- `evidencias_ab/`: Registros completos de Apache Benchmark (`ab`), inspección de cabeceras (`curl -I`) y negociación criptográfica (`openssl s_client`).

## Reproducción rápida
1. Generar certificado autofirmado para laboratorio:
   ```bash
   mkdir -p ssl
   openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout ssl/portal.key -out ssl/portal.crt -subj "/CN=portal.universidad.edu.ec"