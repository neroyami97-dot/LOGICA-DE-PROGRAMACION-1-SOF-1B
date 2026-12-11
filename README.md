# Verificador Educativo de Enlaces y Mensajes Sospechosos (Anti-Phishing)

**Proyecto Integrador:** El impacto de las nuevas tecnologias en la sociedad: desarrollo y proyeccion de soluciones informaticas  
-**Asignatura:** Logica de Programacion  
-**Integrante:** Yandry Sneyder Aviles Shiguango  
-**Fecha:** Diciembre 2026  

---

## Objetivo del sistema

Desarrollar una herramienta informatica en Python que analice enlaces (URL) y mensajes de texto (SMS, correos o chats) mediante reglas heuristicas basicas, con el fin de estimar su nivel de riesgo de phishing, explicar las señales de alerta detectadas y fomentar habitos seguros de navegacion en usuarios no tecnicos.

---

## Descripcion de funcionalidades

1. **Analisis de enlaces (URL):** Evalua protocolo (`http` frente a `https`), presencia del simbolo `@`, uso de direcciones IP numericas, servicios acortadores, extensiones de dominio de riesgo, longitud excesiva y exceso de guiones o subdominios.
2. **Analisis de mensajes completos:** Detecta lenguaje de urgencia o ingenieria social, identifica menciones de entidades comunmente suplantadas combinadas con presion y analiza automaticamente cualquier enlace incrustado en el texto.
3. **Clasificacion de riesgo y recomendaciones:** Asigna un puntaje de 0 a 100, clasifica el caso en nivel BAJO, MEDIO o ALTO y muestra acciones preventivas concretas.
4. **Guia educativa integrada:** Presenta un resumen practico sobre las principales tecnicas de engaño digital.
5. **Historial y estadisticas de sesion:** Calcula el total de elementos evaluados, el promedio de riesgo y el porcentaje de casos de riesgo alto.
6. **Exportacion de reporte:** Genera un archivo `reporte_analisis.txt` con el detalle completo de los analisis y metricas de la sesion.

---

## Arquitectura y estructura del repositorio

El software se organiza en una arquitectura de tres capas para separar datos, logica e interfaz:

```text
verificador-phishing-python/
├── README.md
├── main.py              # Capa de presentacion (menu interactivo en consola)
├── analizador.py        # Capa de logica (funciones, condicionales, bucles y reportes)
├── reglas.py            # Capa de datos (tuplas, listas y diccionarios de reglas)
└── diagramas/
    ├── casos_de_uso.png # Diagrama de funcionalidad (Unidad 1)
    ├── arquitectura.png # Diagrama de arquitectura por capas (Unidad 1)
    └── flujo_analisis.png # Diagrama de flujo del algoritmo principal (Unidad 2)
