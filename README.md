# Verificador Educativo de Enlaces y Mensajes Sospechosos (Anti-Phishing)

- **Proyecto Integrador:** El impacto de las nuevas tecnologías en la sociedad: desarrollo y proyección de soluciones informáticas
- **Asignatura:** Lógica de Programación
- **Integrante:** Sneyder Yandry Aviles Shiguango
- **Fecha:** 13 de Diciembre del 2026

---

## Objetivo del sistema

Desarrollar una herramienta informática en Python que analice enlaces (URL) y mensajes de texto (SMS, correos o chats) mediante reglas heurísticas básicas, con el fin de estimar su nivel de riesgo de phishing, explicar las señales de alerta detectadas y fomentar hábitos seguros de navegación en usuarios no técnicos.

---

## Descripción de funcionalidades

1. **Análisis de enlaces (URL):** Evalúa protocolo (`http` frente a `https`), presencia del símbolo `@`, uso de direcciones IP numéricas, servicios acortadores, extensiones de dominio de riesgo, longitud excesiva y exceso de guiones o subdominios.
2. **Análisis de mensajes completos:** Detecta lenguaje de urgencia o ingeniería social, identifica menciones de entidades comúnmente suplantadas combinadas con presión y analiza automáticamente cualquier enlace incrustado en el texto.
3. **Clasificación de riesgo y recomendaciones:** Asigna un puntaje de 0 a 100, clasifica el caso en nivel BAJO, MEDIO o ALTO y muestra acciones preventivas concretas.
4. **Guía educativa integrada:** Presenta un resumen práctico sobre las principales técnicas de engaño digital.
5. **Historial y estadísticas de sesión:** Calcula el total de elementos evaluados, el promedio de riesgo y el porcentaje de casos de riesgo alto.
6. **Exportación de reporte:** Genera un archivo `reporte_analisis.txt` con el detalle completo de los análisis y métricas de la sesión.

---

## Arquitectura y estructura del repositorio

El software se organiza en una arquitectura de tres capas para separar datos, lógica e interfaz:

```text
LOGICA-DE-PROGRAMACION-1-SOF-1B/
├── README.md
├── main.py                # Capa de presentación (menú interactivo en consola)
├── analizador.py          # Capa de lógica (funciones, condicionales, bucles y reportes)
├── reglas.py              # Capa de datos (tuplas, listas y diccionarios de reglas)
└── diagramas/
    ├── casos_de_uso.png   # Diagrama de funcionalidad (Unidad 1)
    ├── arquitectura.png   # Diagrama de arquitectura por capas (Unidad 1)
    └── flujo_analisis.png # Diagrama de flujo del algoritmo principal (Unidad 2)
```

---

## Integración de las cuatro unidades de la asignatura

- **Unidad 1 (Resolución de problemas y entorno):** Formulación de la problemática del phishing, descomposición en pasos, diseño de diagramas funcionales y de arquitectura, y depuración en entorno Python.
- **Unidad 2 (Manejo de datos, algoritmos y diagramas de flujo):** Uso de variables, tipos de datos (`str`, `int`, `float`, `bool`), operadores aritméticos con prioridad de operaciones y diagrama de flujo del proceso de evaluación.
- **Unidad 3 (Lógica de programación):** Aplicación de estructuras condicionales (`if/elif/else`), operadores relacionales y lógicos (`and`, `or`), ciclos (`while`, `for`) y alteradores de ciclo (`break`, `continue`).
- **Unidad 4 (Estructuras de datos y funciones):** Modularización mediante funciones con parámetros y uso combinado de tuplas, listas y diccionarios.

---

## Requisitos y ejecución

El sistema utiliza únicamente Python 3 y su biblioteca estándar (no requiere instalar librerías externas).

1. Hacer clic en el botón verde **Code** y seleccionar **Download ZIP**.
2. Descomprimir la carpeta descargada en la computadora.
3. Abrir la carpeta en Visual Studio Code (o cualquier editor de Python) y ejecutar el archivo `main.py`.
