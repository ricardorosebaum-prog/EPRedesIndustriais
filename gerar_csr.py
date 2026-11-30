import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID


BASE_DIR = Path(__file__).resolve().parent


def main():

    with open(BASE_DIR / 'my_key.pem', 'rb') as arquivo_chave:
        chave_privada = serialization.load_pem_private_key(
            arquivo_chave.read(), password=None
        )

    nome = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'BR'),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'SAO PAULO'),
        x509.NameAttribute(NameOID.LOCALITY_NAME, 'SAO PAULO'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'EPUSP'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'PMR'),
        x509.NameAttribute(NameOID.COMMON_NAME, '14606119'),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, 'ricardorosebaum@usp.br'),
    ])

    csr = x509.CertificateSigningRequestBuilder().subject_name(nome).sign(
        chave_privada, hashes.SHA256()
    )
    (BASE_DIR / 'server.csr').write_bytes(csr.public_bytes(serialization.Encoding.PEM))

    agora = datetime.now(timezone.utc)
    certificado_autoassinado = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(chave_privada.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(chave_privada, hashes.SHA256())
    )
    (BASE_DIR / 'server_self_signed.pem').write_bytes(
        certificado_autoassinado.public_bytes(serialization.Encoding.PEM)
    )




if __name__ == '__main__':
    main()
