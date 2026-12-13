# FRP: salida de Netfree por casa

La guía completa está en [docs/frp-casa.md](../../docs/frp-casa.md).

`templates/` contiene configuraciones de referencia, **sin secretos**. Los archivos
con `@VARIABLE@` requieren sustitución antes de validarlos o instalarlos.
Son ejemplos para una réplica nueva; copiarlos al repositorio no instala servicios.

Las unidades, Stunnel, SSH dedicado y reglas de red se contrastaron con la prueba
en funcionamiento. Los TOML de FRP son reconstrucciones para una instalación
nueva a partir del esquema oficial de FRP 0.72.1; usan `tokenSource` para mantener
el token fuera del archivo de ejemplo. No son exportaciones de los TOML privados
del servidor. Los archivos privados originales no se leyeron para documentarlos.

No ejecutar el instalador principal de Netfree sobre el servidor doméstico.
No reiniciar SSH o Stunnel de la VPS para instalar esta extensión.
