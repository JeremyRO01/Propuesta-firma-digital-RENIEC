"""
Propuesta de Mejora - Actividad 8
Sistema de Firma Digital con Verificación RENIEC
Backend Flask
"""

from flask import Flask, request, jsonify, render_template
import hashlib, base64, datetime, time

from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)

# ── Claves RSA (se generan al iniciar el servidor) ──
CLAVE_PRIVADA = rsa.generate_private_key(
    public_exponent=65537, key_size=2048, backend=default_backend()
)
CLAVE_PUBLICA = CLAVE_PRIVADA.public_key()

# ── RENIEC simulado ──────────────────────────────────
RENIEC_DB = {
    "12345678": {"nombre": "Juan Carlos Pérez López",  "dni": "12345678", "fecha_nac": "15/03/1990", "estado": "VIGENTE",  "departamento": "Ancash"},
    "87654321": {"nombre": "María Elena Torres Ríos",  "dni": "87654321", "fecha_nac": "22/07/1985", "estado": "VIGENTE",  "departamento": "Lima"},
    "11223344": {"nombre": "Carlos Andrés Vega Soto",  "dni": "11223344", "fecha_nac": "05/11/1995", "estado": "VIGENTE",  "departamento": "La Libertad"},
    "99887766": {"nombre": "Ana Lucía Mendoza Cruz",   "dni": "99887766", "fecha_nac": "30/01/1988", "estado": "VENCIDO",  "departamento": "Ancash"},
}

# ── Sesión en memoria ────────────────────────────────
sesion = {
    "datos_reniec": None,
    "doc_firmado":  "",
    "firma":        "",
    "hash_orig":    "",
}

# ── Rutas ────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/reniec", methods=["POST"])
def consultar_reniec():
    dni = request.json.get("dni", "").strip()
    if len(dni) != 8 or not dni.isdigit():
        return jsonify({"exito": False, "error": "DNI inválido"}), 400

    time.sleep(1.0)  # simula latencia de red

    if dni not in RENIEC_DB:
        return jsonify({"exito": False, "error": "DNI no encontrado en RENIEC"})

    datos = RENIEC_DB[dni]
    sesion["datos_reniec"] = datos if datos["estado"] == "VIGENTE" else None
    return jsonify({"exito": True, "datos": datos})


@app.route("/api/firmar", methods=["POST"])
def firmar():
    if not sesion["datos_reniec"]:
        return jsonify({"exito": False, "error": "Identidad no verificada. Ve al paso 1."}), 400

    contenido = request.json.get("contenido", "").strip()
    if not contenido:
        return jsonify({"exito": False, "error": "El documento está vacío."}), 400

    d = sesion["datos_reniec"]
    doc_completo = (
        f"{contenido}\n\n"
        f"--- Metadatos de firma ---\n"
        f"Firmante: {d['nombre']}\n"
        f"DNI verificado: {d['dni']}\n"
        f"Fecha de firma: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n"
        f"Verificado por: RENIEC API (simulado)"
    )

    hash_doc = hashlib.sha256(doc_completo.encode()).hexdigest()
    firma_bytes = CLAVE_PRIVADA.sign(
        doc_completo.encode(),
        padding.PSS(mgf=padding.MGF1(crypto_hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        crypto_hashes.SHA256()
    )
    firma_b64 = base64.b64encode(firma_bytes).decode()

    sesion["doc_firmado"] = doc_completo
    sesion["firma"]       = firma_b64
    sesion["hash_orig"]   = hash_doc

    return jsonify({
        "exito":    True,
        "firmante": d["nombre"],
        "dni":      d["dni"],
        "hash":     hash_doc,
        "firma":    firma_b64[:64] + "...",
        "fecha":    datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    })


@app.route("/api/verificar", methods=["POST"])
def verificar():
    if not sesion["firma"]:
        return jsonify({"exito": False, "error": "No hay documento firmado aún. Ve al paso 2."}), 400

    doc_a_verificar = request.json.get("contenido", sesion["doc_firmado"])
    hash_actual     = hashlib.sha256(doc_a_verificar.encode()).hexdigest()

    try:
        CLAVE_PUBLICA.verify(
            base64.b64decode(sesion["firma"]),
            doc_a_verificar.encode(),
            padding.PSS(mgf=padding.MGF1(crypto_hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            crypto_hashes.SHA256()
        )
        valida = True
    except Exception:
        valida = False

    return jsonify({
        "exito":        True,
        "valida":       valida,
        "hash_actual":  hash_actual,
        "hash_orig":    sesion["hash_orig"],
        "coinciden":    hash_actual == sesion["hash_orig"],
        "firmante":     sesion["datos_reniec"]["nombre"] if sesion["datos_reniec"] else "—",
    })


if __name__ == "__main__":
    print("\n Sistema de Firma Digital + RENIEC")
    print(" Abre tu navegador en: http://127.0.0.1:5000\n")
    app.run(debug=True)
