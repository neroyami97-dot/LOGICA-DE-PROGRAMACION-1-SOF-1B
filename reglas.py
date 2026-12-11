"""
Modulo: reglas.py
Capa de datos del Verificador Educativo de Phishing.
Define tuplas, listas y diccionarios con patrones sospechosos y pesos de riesgo.
"""

# Tupla con servicios acortadores de enlaces (inmutable, no cambia en ejecucion)
ACORTADORES_URL = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "cutt.ly",
    "is.gd",
    "rb.gy",
    "ow.ly",
    "shorturl.at",
)

# Tupla con extensiones de dominio frecuentemente usadas en estafas temporales
EXTENSIONES_RIESGO = (
    ".xyz",
    ".top",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".click",
    ".work",
)

# Tupla con servicios o marcas comunmente suplantadas en mensajes falsos
MARCAS_COMUNES = (
    "banco",
    "paypal",
    "netflix",
    "amazon",
    "whatsapp",
    "instagram",
    "facebook",
    "google",
    "microsoft",
    "apple",
    "correos",
    "dhl",
    "visa",
    "mastercard",
)

# Lista de palabras o frases que buscan generar urgencia o miedo en la victima
PALABRAS_URGENCIA = [
    "urgente",
    "inmediato",
    "bloqueada",
    "suspendida",
    "cuenta limitada",
    "verifica ahora",
    "ultimo aviso",
    "último aviso",
    "ganaste",
    "premio",
    "reclama",
    "actualiza tus datos",
    "contraseña",
    "clave",
    "transferencia retenida",
    "paquete retenido",
    "haz clic aqui",
    "haz clic aquí",
    "pago pendiente",
]

# Diccionario con el puntaje asignado a cada señal de alerta detectada
PESOS_RIESGO = {
    "protocolo_http": 20,
    "sin_protocolo": 15,
    "uso_arroba": 25,
    "direccion_ip": 25,
    "acortador": 20,
    "extension_riesgo": 15,
    "longitud_excesiva": 10,
    "exceso_guiones_o_subdominios": 15,
    "palabra_urgencia": 12,
    "suplantacion_con_urgencia": 20,
}

# Diccionario educativo para explicar a los usuarios las señales de alerta
GUIA_EDUCATIVA = {
    "Protocolo HTTPS": "Los sitios legitimos suelen usar https:// para cifrar la conexion. Sin embargo, HTTPS por si solo no garantiza que el sitio sea real.",
    "Enlaces acortados": "Servicios como bit.ly ocultan la direccion real de destino. Evita abrirlos si provienen de desconocidos.",
    "Sentido de urgencia": "Frases como 'cuenta bloqueada' o 'ultimo aviso' buscan que actues rapido sin verificar la fuente.",
    "Direcciones IP o simbolo @": "Un enlace con numeros (ej. 192.168.1.5) o con '@' en la direccion suele usarse para disfrazar el dominio verdadero.",
    "Subdominios excesivos": "Direcciones como 'seguridad.banco-verificacion.sitio-falso.xyz' imitan nombres reales para confundir al usuario.",
}