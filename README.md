# TurnoClaro

Aplicacion web para gestionar turnos de pequenos negocios. Incluye login, sesiones, SQLite, validacion frontend/backend, control de acceso por usuario y Docker.

## Inicio rapido

```powershell
docker compose up --build
```

Abrir `http://localhost:5000`.

Credenciales demo: `demo@turnoclaro.local` / `TurnoClaro#2026`

## Seguridad

- Contraseñas con Argon2id.
- Cookies HttpOnly, SameSite=Lax y Secure configurable.
- CSRF token para operaciones mutables.
- Consultas parametrizadas con SQLite.
- Validacion de entrada en navegador y servidor.
- CSP, X-Content-Type-Options, Referrer-Policy y frame protection.
- Limite de request y rate limit basico para login.
