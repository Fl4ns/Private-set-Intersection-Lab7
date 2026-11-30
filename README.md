# Private-set-Intersection-Lab7

En este repositorio se encuentra el desarrollo asociado al laboratorio Nro 7 de la asignatura de Criptografía y Seguridad de la información (TEL252)


### Integrantes del equipo

| Nombre              | Rol         |
| ------------------- | ----------- |
| Constanza Acosta    | 202330019-5 |
| Ignacia Marquez     | 202030015-1 |
| Hanz Varela         | 202230014-0 |

### Contexto:
Cada año se filtran miles de millones de contraseñas, y tu navegador puede avisarte si una contraseña tuya está entre ellas. Pero no puedes enviar tu contraseña (ni su hash) a un servidor ajeno, y el servidor no puede enviarte la base de datos completa de filtraciones. Diferentes navegadores resuelven este problema con una idea que ya conocen, propuesta por Catherine Meadows (1986). Si cada parte eleva un valor a su propio secreto, el orden de los exponentes no importa, igual que en DH.

### Objetivo:
**Aplicación:** verificación de contraseñas filtradas. El **navegador** debe saber si una credencial está filtrada sin revelarla, contra un **servidor** con miles de millones de credenciales y sin descargar la base completa.

**Alcance mínimo de la API:** un **servidor** con una base de al menos mil credenciales ficticias, y un **navegador** que consulta una credencial y sabe si está en la base sin revelarla.

### Links de apoyo:
https://openmined.org/blog/private-set-intersection-with-diffie-hellman/  
https://crypto.stackexchange.com/questions/95291/the-diffie-hellman-based-private-set-intersection-protocol-cannot-pass-simulatio

# PRESENTACIÓN
https://canva.link/ct827zz4jae9cl0


### Implementación mejorada (Code_RFC)

Se implementó OPRF utilizando Ristretto255-SHA512, según el RFC 9497, mediante la biblioteca `rbcl` basada en libsodium.

### Instalación
Para utilizar el código presentado se necesita instalar las librerías correspondientes a operaciones criptográficas sobre el grupo de `rbcl`, el desarrollo de la API web (`flask`) y el envío de peticiones HTTP (`requests`), para luego poder iniciar el servidor y poder manipularlo para su estudio correspondiente: 


```bash
python -m pip install rbcl==1.1.2 flask requests
```

### Ejecución
Dentro de la carpeta **code** ejecutar lo siguiente para ***iniciar el servidor:***

```bash
python server.py
```

Consultar una contraseña de forma privada mediante `getpass()`:

```bash
python client.py
```

Ejecutar el modo demostración con cuatro contraseñas ficticias:

```bash
python client.py 5000 --demo
```

### Medidas de seguridad del sistema

- Validación de elementos criptográficos recibidos.
- Rechazo de entradas inválidas mediante HTTP 400.
- Límite de 10 consultas por minuto por IP para mitigar ataques de diccionario online.
- Las contraseñas consultadas no se muestran en pantalla.

### Pruebas realizadas

Con el servidor activo, ejecutar:

```bash
python test.py
```

Se comprueba la consistencia del protocolo, la diferenciación de salidas, el rechazo de elementos inválidos y la coincidencia con un vector oficial del RFC 9497.
