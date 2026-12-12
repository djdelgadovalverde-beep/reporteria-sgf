# Reportería SGF

Página web estática (un solo `index.html`) para ver el reporte de encuestas por cadena, local o ECM.

- **Datos:** viven en Supabase (tablas `rpt_sheets` y `rpt_config`). La página no contiene datos ni contraseñas.
- **Acceso de lectura:** contraseña de lectura → solo la pestaña *Reporte*.
- **Administrador:** clic 3 veces en el título → contraseña de administrador → menú completo: cargar Excel, campos y reglas, locales y stock, rutero/ECM, publicar y cambiar contraseñas.
- **Seguridad:** las contraseñas se verifican en Supabase Auth; las reglas RLS solo dejan leer a usuarios `lector`/`admin` y escribir al `admin`.
- Estructura de la base: `supabase/schema.sql`.

Para actualizar los datos: entra como administrador, carga el Excel en la pestaña 1 (y el rutero en *Rutero / ECM*), y en *Publicar y accesos* pulsa **Publicar**.
