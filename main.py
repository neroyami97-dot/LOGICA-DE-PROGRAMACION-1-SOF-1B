"""
Modulo: main.py
Capa de presentacion (interfaz de consola) del Verificador Educativo de Phishing.
Punto de entrada principal del programa.
"""

import analizador
import reglas


def mostrar_encabezado():
    """Imprime el titulo del sistema en consola."""
    print("\n" + "=" * 60)
    print("   VERIFICADOR EDUCATIVO DE ENLACES Y MENSAJES (PHISHING)")
    print("=" * 60)


def mostrar_menu():
    """Muestra las opciones disponibles para el usuario."""
    print("\nMenu principal:")
    print("  1. Analizar un enlace (URL)")
    print("  2. Analizar un mensaje completo (SMS, correo o chat)")
    print("  3. Guia educativa: señales comunes de phishing")
    print("  4. Ver historial y estadisticas de la sesion")
    print("  5. Exportar reporte a archivo de texto")
    print("  6. Salir")


def mostrar_resultado(resultado):
    """Presenta en pantalla el resultado detallado de un analisis."""
    print("\n" + "-" * 60)
    print(f"Tipo analizado : {resultado['tipo']}")
    print(f"Puntaje riesgo : {resultado['puntaje']} / 100")
    print(f"Nivel estimado : {resultado['nivel']}")
    print("-" * 60)

    if len(resultado["hallazgos"]) > 0:
        print("Señales detectadas:")
        for hallazgo in resultado["hallazgos"]:
            print(f"  - {hallazgo}")
    else:
        print("Señales detectadas: Ninguna alerta basica encontrada.")

    print(f"\nRecomendacion: {resultado['recomendacion']}")
    print("-" * 60)


def mostrar_guia_educativa():
    """Recorre el diccionario educativo e imprime consejos de prevencion."""
    print("\n" + "=" * 60)
    print("   GUIA RAPIDA: COMO IDENTIFICAR PHISHING")
    print("=" * 60)
    for tema, descripcion in reglas.GUIA_EDUCATIVA.items():
        print(f"\n[{tema}]")
        print(f"  {descripcion}")
    print("\n" + "=" * 60)


def mostrar_historial(historial):
    """Muestra el resumen de evaluaciones realizadas durante la ejecucion."""
    if len(historial) == 0:
        print("\nAun no se han realizado analisis en esta sesion.")
        return

    stats = analizador.calcular_estadisticas(historial)

    print("\n" + "=" * 60)
    print("   HISTORIAL Y ESTADISTICAS DE LA SESION")
    print("=" * 60)
    print(f"Total analizados      : {stats['total']}")
    print(f"Promedio de riesgo    : {stats['promedio_riesgo']} / 100")
    print(
        f"Niveles               : Alto={stats['altos']} | Medio={stats['medios']} | Bajo={stats['bajos']}"
    )
    print(f"Casos de riesgo alto  : {stats['porcentaje_alto']}%")
    print("-" * 60)

    for indice, item in enumerate(historial, start=1):
        resumen_texto = item["entrada"]
        if len(resumen_texto) > 45:
            resumen_texto = resumen_texto[:45] + "..."
        print(f"{indice}. [{item['tipo']}] {item['nivel']} ({item['puntaje']}/100) -> {resumen_texto}")


def ejecutar_programa():
    """Ciclo principal del programa que gestiona la interaccion con el usuario."""
    historial = []  # Lista donde se almacenan los diccionarios de cada analisis
    mostrar_encabezado()

    # Bucle repetitivo while para mantener activo el menu hasta que el usuario salga
    while True:
        mostrar_menu()
        opcion = input("\nSelecciona una opcion (1-6): ").strip()

        if opcion == "1":
            url = input("\nPega o escribe el enlace a analizar: ").strip()
            if url == "":
                print("Error: no ingresaste ningun enlace.")
                continue

            resultado = analizador.analizar_enlace(url)
            historial.append(resultado)
            mostrar_resultado(resultado)

        elif opcion == "2":
            mensaje = input("\nPega o escribe el mensaje sospechoso: ").strip()
            if mensaje == "":
                print("Error: el mensaje no puede estar vacio.")
                continue

            resultado = analizador.analizar_mensaje(mensaje)
            historial.append(resultado)
            mostrar_resultado(resultado)

        elif opcion == "3":
            mostrar_guia_educativa()

        elif opcion == "4":
            mostrar_historial(historial)

        elif opcion == "5":
            guardado = analizador.exportar_reporte(historial)
            if guardado:
                print("\nReporte guardado correctamente en 'reporte_analisis.txt'.")
            else:
                print("\nNo hay analisis registrados todavia para exportar.")

        elif opcion == "6":
            print("\nGracias por usar el Verificador Educativo de Phishing. Hasta pronto.")
            break

        else:
            print("\nOpcion no valida. Ingresa un numero del 1 al 6.")


# Punto de arranque estandar en Python
if __name__ == "__main__":
    ejecutar_programa()