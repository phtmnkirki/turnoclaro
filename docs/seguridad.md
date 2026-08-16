# Evidencias de seguridad - TurnoClaro

## SAST

Ejecutar desde la raiz:

```powershell
pip install bandit
bandit -r app.py -f json -o reports/bandit.json
```

Revision del codigo: no se detectaron secretos, consultas SQL concatenadas ni `debug=True`. Las consultas usan placeholders, las contrasenas usan Argon2id, y las operaciones POST validan CSRF.

## DAST

Con la aplicacion ejecutandose en `http://localhost:5000`, usar OWASP ZAP Baseline:

```powershell
docker run --rm --network host -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:5000 -r zap-report.html
```

Verificaciones manuales: `/dashboard` redirige al login sin sesion; un usuario no puede borrar turnos de otro usuario; no se aceptan POST sin CSRF; los headers de seguridad se envian en las respuestas.

## Trivy

```powershell
docker build -t turnoclaro:1.0.0 .
trivy image --severity HIGH,CRITICAL --ignore-unfixed turnoclaro:1.0.0
```

Registrar en el reporte la fecha, version de Trivy, imagen revisada y resumen de hallazgos. La imagen usa `python:3.12-slim`, usuario no root y no instala herramientas de compilacion en runtime.
