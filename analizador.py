"""
Modulo: analizador.py
Capa de logica de negocio del Verificador Educativo de Phishing.
Implementa las funciones de evaluacion, clasificacion, estadisticas y exportacion.
"""

from datetime import datetime
import reglas


def contiene_direccion_ip(url):
    """
    Verifica si el host de una URL corresponde a una direccion IPv4 numerica.
    Ejemplo: http://192.168.0.10/login -> True
    """
    # Se elimina el protocolo para aislar el dominio o host
    sin_protocolo = url.replace("https://", "").replace("http://", "")
    host = sin_protocolo.split("/")[0]
    host = host.split(":")[0]  # Se descarta un posible puerto (ej. :8080)

    partes = host.split(".")

    # Una direccion IPv4 valida tiene exactamente 4 bloques separados por puntos
    if len(partes) != 4:
        return False

    # Se recorre cada bloque para comprobar que sea numerico y este entre 0 y 255
    for bloque in partes:
        if not bloque.isdigit():
            return False
        numero = int(bloque)
        if numero < 0 or numero > 255:
            return False

    return True


def clasificar_riesgo(puntaje):
    """
    Clasifica el puntaje numerico (0 a 100) en un nivel de riesgo
    y devuelve una recomendacion educativa usando estructuras condicionales.
    """
    if puntaje >= 60:
        nivel = "ALTO"
        recomendacion = (
            "No abras el enlace ni ingreses datos personales. "
            "Verifica directamente desde la pagina o aplicacion oficial."
        )
    elif puntaje >= 30:
        nivel = "MEDIO"
        recomendacion = (
            "Precaucion: existen señales inusuales. Confirma el remitente "
            "por otro canal antes de interactuar."
        )
    else:
        nivel = "BAJO"
        recomendacion = (
            "No se detectaron alertas criticas con las reglas basicas, "
            "pero revisa siempre el dominio antes de ingresar contraseñas."
        )

    return nivel, recomendacion


def analizar_enlace(url):
    """
    Evalua una URL segun multiples reglas heurísticas de seguridad.
    Retorna un diccionario con el puntaje, nivel de riesgo y hallazgos.
    """
    url_limpia = url.strip().lower()
    puntaje = 0
    hallazgos = []

    # 1. Verificacion del protocolo de conexion
    if url_limpia.startswith("http://"):
        puntaje += reglas.PESOS_RIESGO["protocolo_http"]
        hallazgos.append("Usa protocolo HTTP sin cifrado en lugar de HTTPS.")
    elif not url_limpia.startswith("https://"):
        puntaje += reglas.PESOS_RIESGO["sin_protocolo"]
        hallazgos.append("No especifica protocolo seguro HTTPS al inicio.")

    # 2. Presencia del simbolo '@' (puede ocultar el dominio real)
    if "@" in url_limpia:
        puntaje += reglas.PESOS_RIESGO["uso_arroba"]
        hallazgos.append("Contiene el simbolo '@', usado para enmascarar destinos.")

    # 3. Uso de direccion IP en lugar de un nombre de dominio
    if contiene_direccion_ip(url_limpia):
        puntaje += reglas.PESOS_RIESGO["direccion_ip"]
        hallazgos.append("Utiliza una direccion IP numerica en vez de un dominio.")

    # 4. Deteccion de acortadores de URL mediante ciclo for y break
    for acortador in reglas.ACORTADORES_URL:
        if acortador in url_limpia:
            puntaje += reglas.PESOS_RIESGO["acortador"]
            hallazgos.append(f"Usa un acortador de enlaces ({acortador}) que oculta el destino.")
            break  # Basta detectar un acortador para aplicar la alerta

    # 5. Deteccion de extensiones de dominio de riesgo
    for extension in reglas.EXTENSIONES_RIESGO:
        if extension in url_limpia:
            puntaje += reglas.PESOS_RIESGO["extension_riesgo"]
            hallazgos.append(f"Incluye una extension frecuentemente asociada a estafas ({extension}).")
            break

    # 6. Longitud inusualmente extensa
    if len(url_limpia) > 75:
        puntaje += reglas.PESOS_RIESGO["longitud_excesiva"]
        hallazgos.append(f"El enlace es muy largo ({len(url_limpia)} caracteres).")

    # 7. Exceso de guiones o subdominios (operador logico 'or')
    sin_proto = url_limpia.replace("https://", "").replace("http://", "")
    dominio = sin_proto.split("/")[0]
    if dominio.count("-") >= 3 or dominio.count(".") >= 4:
        puntaje += reglas.PESOS_RIESGO["exceso_guiones_o_subdominios"]
        hallazgos.append("El dominio tiene demasiados guiones o subdominios.")

    # Se limita el puntaje maximo a 100 para mantener una escala porcentual clara
    if puntaje > 100:
        puntaje = 100

    nivel, recomendacion = clasificar_riesgo(puntaje)

    # Resultado estructurado en un diccionario
    return {
        "tipo": "Enlace",
        "entrada": url.strip(),
        "puntaje": puntaje,
        "nivel": nivel,
        "hallazgos": hallazgos,
        "recomendacion": recomendacion,
        "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def analizar_mensaje(mensaje):
    """
    Evalua un mensaje de texto (SMS, correo o chat) buscando lenguaje de urgencia,
    posible suplantacion de marcas y enlaces incrustados.
    """
    texto_limpio = mensaje.strip().lower()
    puntaje = 0
    hallazgos = []
    palabras_encontradas = []

    # 1. Busqueda de palabras de urgencia o ingenieria social
    for palabra in reglas.PALABRAS_URGENCIA:
        if palabra in texto_limpio:
            palabras_encontradas.append(palabra)
            puntaje += reglas.PESOS_RIESGO["palabra_urgencia"]

    if len(palabras_encontradas) > 0:
        lista_texto = ", ".join(palabras_encontradas)
        hallazgos.append(f"Contiene lenguaje de urgencia o engaño: {lista_texto}.")

    # 2. Comprobacion de marcas conocidas combinadas con urgencia (operador 'and')
    marca_detectada = ""
    for marca in reglas.MARCAS_COMUNES:
        if marca in texto_limpio:
            marca_detectada = marca
            break

    if marca_detectada != "" and len(palabras_encontradas) > 0:
        puntaje += reglas.PESOS_RIESGO["suplantacion_con_urgencia"]
        hallazgos.append(
            f"Menciona una entidad conocida ('{marca_detectada}') junto con mensajes de presion."
        )

    # 3. Extraccion y analisis de posibles enlaces dentro del mensaje
    palabras_del_mensaje = mensaje.split()
    enlaces_detectados = 0

    for token in palabras_del_mensaje:
        limpio = token.strip(".,;:!?\"'()[]{}")
        minuscula = limpio.lower()

        # Determinar si la palabra parece un enlace
        es_url = (
            minuscula.startswith("http://")
            or minuscula.startswith("https://")
            or minuscula.startswith("www.")
        )

        # Si no parece enlace, se salta a la siguiente palabra con continue
        if not es_url:
            continue

        enlaces_detectados += 1
        resultado_url = analizar_enlace(limpio)
        puntaje += resultado_url["puntaje"]

        if len(resultado_url["hallazgos"]) > 0:
            for detalle in resultado_url["hallazgos"]:
                hallazgos.append(f"Enlace detectado ({limpio}): {detalle}")
        else:
            hallazgos.append(f"Contiene un enlace ({limpio}) sin alertas tecnicas graves.")

    if puntaje > 100:
        puntaje = 100

    nivel, recomendacion = clasificar_riesgo(puntaje)

    return {
        "tipo": "Mensaje",
        "entrada": mensaje.strip(),
        "puntaje": puntaje,
        "nivel": nivel,
        "hallazgos": hallazgos,
        "recomendacion": recomendacion,
        "enlaces_detectados": enlaces_detectados,
        "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def calcular_estadisticas(historial):
    """
    Calcula metricas de la sesion aplicando operadores aritmeticos
    y prioridad de operaciones sobre la lista de analisis realizados.
    """
    total = len(historial)

    if total == 0:
        return {
            "total": 0,
            "promedio_riesgo": 0.0,
            "altos": 0,
            "medios": 0,
            "bajos": 0,
            "porcentaje_alto": 0.0,
        }

    suma_puntajes = 0
    altos = 0
    medios = 0
    bajos = 0

    for item in historial:
        suma_puntajes += item["puntaje"]
        if item["nivel"] == "ALTO":
            altos += 1
        elif item["nivel"] == "MEDIO":
            medios += 1
        else:
            bajos += 1

    # Prioridad de operaciones con parentesis para obtener promedios y porcentajes
    promedio_riesgo = round(suma_puntajes / total, 2)
    porcentaje_alto = round((altos / total) * 100, 2)

    return {
        "total": total,
        "promedio_riesgo": promedio_riesgo,
        "altos": altos,
        "medios": medios,
        "bajos": bajos,
        "porcentaje_alto": porcentaje_alto,
    }


def exportar_reporte(historial, nombre_archivo="reporte_analisis.txt"):
    """
    Guarda el historial de evaluaciones y estadisticas en un archivo de texto plano.
    Retorna True si se guardo correctamente o False si no habia datos.
    """
    if len(historial) == 0:
        return False

    stats = calcular_estadisticas(historial)

    with open(nombre_archivo, "w", encoding="utf-8") as archivo:
        archivo.write("REPORTE DE VERIFICACION ANTI-PHISHING\n")
        archivo.write("=" * 50 + "\n")
        archivo.write(f"Fecha de generacion: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        archivo.write(f"Total de elementos analizados: {stats['total']}\n")
        archivo.write(f"Promedio de riesgo: {stats['promedio_riesgo']} / 100\n")
        archivo.write(
            f"Distribucion -> Alto: {stats['altos']} | Medio: {stats['medios']} | Bajo: {stats['bajos']}\n"
        )
        archivo.write(f"Porcentaje de riesgo alto: {stats['porcentaje_alto']}%\n")
        archivo.write("=" * 50 + "\n\n")

        for indice, item in enumerate(historial, start=1):
            archivo.write(f"Analisis #{indice} ({item['tipo']}) - {item['fecha']}\n")
            archivo.write(f"Contenido: {item['entrada']}\n")
            archivo.write(f"Puntaje: {item['puntaje']}/100 | Nivel: {item['nivel']}\n")
            if len(item["hallazgos"]) > 0:
                archivo.write("Hallazgos:\n")
                for h in item["hallazgos"]:
                    archivo.write(f"  - {h}\n")
            else:
                archivo.write("Hallazgos: Ninguna señal de riesgo basica detectada.\n")
            archivo.write(f"Recomendacion: {item['recomendacion']}\n")
            archivo.write("-" * 50 + "\n")

    return True