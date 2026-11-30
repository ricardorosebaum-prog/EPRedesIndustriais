import argparse
import base64
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID


ca_root_cert_pem = b'''-----BEGIN CERTIFICATE-----
MIIEGzCCAwOgAwIBAgIULE3qtN7j/RwpIpygycfu2kYbnCMwDQYJKoZIhvcNAQEL
BQAwgZwxCzAJBgNVBAYTAkJSMRIwEAYDVQQIDAlTQU8gUEFVTE8xEjAQBgNVBAcM
CVNBTyBQQVVMTzEOMAwGA1UECgwFRVBVU1AxDDAKBgNVBAsMA1BNUjEVMBMGA1UE
AwwMUE1SMzQxMiBSb290MTAwLgYJKoZIhvcNAQkBFiFwbXIzNDEyUmVkZXNJbmR1
c3RyaWFpc0BnbWFpbC5jb20wHhcNMjYxMDIyMjExNzI5WhcNMzYxMDE5MjExNzI5
WjCBnDELMAkGA1UEBhMCQlIxEjAQBgNVBAgMCVNBTyBQQVVMTzESMBAGA1UEBwwJ
U0FPIFBBVUxPMQ4wDAYDVQQKDAVFUFVTUDEMMAoGA1UECwwDUE1SMRUwEwYDVQQD
DAxQTVIzNDEyIFJvb3QxMDAuBgkqhkiG9w0BCQEWIXBtcjM0MTJSZWRlc0luZHVz
dHJpYWlzQGdtYWlsLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
ANd5vSQMcxO8jLDkYRQYPoMjCza5KRWk4sESTUNo17fxvfMu6g0gnmiv67XXzBP/
mhgg/D6F1Td/q2HIyKypW6QwMpNrzcREUhKdIa9amcbLnBYiJ1ROnr51fQE1YePr
uyAs8Qnzh7wrnYcThrjE4HnwH7EE5asAXuecnup4nQ/rKd4DON0craKZX47rbjZy
3Bi/LIvrelAn0XNOrwoKY2HQ3npDWW4XqnL5pkFEYpCZCPpANmxHfYu9ZEp02JCK
yEr5lJ/NYWd0Hp3vYQTBz0F9RplVHwq/5OKfbO9kpQl9qyVIjg0fM98tQATuEH4w
ax3UC29RcLpt28BTnfmlUzMCAwEAAaNTMFEwHQYDVR0OBBYEFE69O0l1nlTm2X/B
Aj3959q05FBdMB8GA1UdIwQYMBaAFE69O0l1nlTm2X/BAj3959q05FBdMA8GA1Ud
EwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAWAX6eaABC9w3nWV+yuCer1
7CGw/9Dr0/swKwx58dSzG1Q4Zq0k8PXfNQcW0nYQlSzjVyvafkmRcsxT7zMp217A
Qecaa2x+MAFs3QSWHZbrNhVQCpeQjjAJ02TBcjAkPGTZdRla7t8frcTN+X0U/RoV
1561+4/cIb87rGk5URBXGpuPBdgaRtoF3Lt4voGJ15GNX7v0um4QtMG0Xfwd7Zhn
H9pFt7coJYZl3gCW4wZDKKNUimiIzKw63Yvg57GiRh2Buq0bgxy4ig5evJocuhDa
W4i5ALii7IjgsRj8ByZ2Ebl3p/y1JRrpdUiX7ayMKTG9RvvmSmJV5JhAwZTSWVE=
-----END CERTIFICATE-----
'''


def verificar_certificado(certificado_pem, usp_esperado):
    try:
        cert = x509.load_pem_x509_certificate(certificado_pem)
    except ValueError:
        return None, 'o PEM recebido não é um certificado X.509 válido'

    def common_name(nome):
        atributos = nome.get_attributes_for_oid(NameOID.COMMON_NAME)
        return atributos[0].value if atributos else None

    cn_requerente = common_name(cert.subject)
    if cn_requerente != usp_esperado:
        return None, f'CN do certificado ({cn_requerente!r}) não corresponde ao USP informado ({usp_esperado!r})'

    raiz = x509.load_pem_x509_certificate(ca_root_cert_pem)
    cn_raiz = common_name(raiz.subject)
    cn_emissor = common_name(cert.issuer)
    if cn_emissor != cn_raiz:
        return None, f'CN do emissor ({cn_emissor!r}) não corresponde à AC confiável ({cn_raiz!r})'

    agora = datetime.now(timezone.utc)
    if agora < cert.not_valid_before_utc or agora > cert.not_valid_after_utc:
        return None, 'o certificado está fora do período de validade'

    try:
        raiz.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm
        )
    except (InvalidSignature, TypeError, ValueError):
        return None, 'a assinatura do certificado não é válida para a AC confiável'

    chave_publica = cert.public_key()
    if not isinstance(chave_publica, rsa.RSAPublicKey):
        return None, 'a chave pública do certificado não é RSA'
    return chave_publica, None


def main():
    parser = argparse.ArgumentParser(description='Faz login criptografado no servidor Flask.')
    parser.add_argument('email')
    parser.add_argument('password')
    parser.add_argument('usp_number', help='CN esperado no certificado do servidor')
    parser.add_argument('--url', default='http://localhost:5000', help='URL base do servidor')
    args = parser.parse_args()

    session = requests.Session()
    try:
        resposta_cert = session.get(urljoin(args.url.rstrip('/') + '/', 'certificado'), timeout=10)
    except requests.RequestException as error:
        parser.error(f'Não foi possível obter o certificado do servidor: {error}')
    if not resposta_cert.ok:
        parser.error(f'Falha ao obter o certificado do servidor: HTTP {resposta_cert.status_code} - {resposta_cert.text}')

    chave_publica_servidor, erro_certificado = verificar_certificado(
        resposta_cert.content, args.usp_number
    )
    if erro_certificado:
        print(f'Certificado rejeitado: {erro_certificado}.', file=sys.stderr)
        raise SystemExit(1)

    # Chave AES (32 bytes), chave HMAC (32 bytes) e IV (16 bytes).
    aes_key = os.urandom(32)
    mac_key = os.urandom(32)
    iv = os.urandom(16)
    session_keys = aes_key + mac_key + iv
    chaves_encriptadas = chave_publica_servidor.encrypt(
        session_keys,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    plaintext = json.dumps(
        {'email': args.email, 'password': args.password},
        ensure_ascii=False
    ).encode('utf-8')
    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    signer = hmac.HMAC(mac_key, hashes.SHA256())
    signer.update(chaves_encriptadas + ciphertext)
    tag = signer.finalize()

    form_data = {
        'session_keys': base64.b64encode(chaves_encriptadas).decode('ascii'),
        'ciphertext': base64.b64encode(ciphertext).decode('ascii'),
        'hmac': base64.b64encode(tag).decode('ascii'),
    }

    try:
        response = session.post(
            urljoin(args.url.rstrip('/') + '/', 'api/login'),
            data=form_data,
            timeout=10
        )
    except requests.RequestException as error:
        parser.error(f'Não foi possível conectar ao servidor: {error}')

    print(response.status_code)
    if response.ok:
        print(session.cookies.get('session_id'))
    elif response.text:
        print(response.text)


if __name__ == '__main__':
    main()
