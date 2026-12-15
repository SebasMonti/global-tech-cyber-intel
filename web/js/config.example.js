// Copia este archivo como config.js (o deja que el workflow de GitHub Pages lo genere).
// SUPABASE_KEY es la clave PÚBLICA del proyecto: "Publishable key" (sb_publishable_…) o la antigua "anon".
// Es pública por diseño: solo permite LEER gracias a las políticas RLS del esquema.
// NUNCA pongas aquí la clave secreta (sb_secret_… / service_role) ni la contraseña de la base de datos.
window.INTEL_CONFIG = {
  SUPABASE_URL: "https://TU-PROYECTO.supabase.co",
  SUPABASE_KEY: "sb_publishable_…",
  CRON_MINUTE: 17,                 // minuto de cada hora en que corre el recolector (UTC)
  TIMEZONE: "America/Costa_Rica"   // zona horaria para mostrar fechas
};
