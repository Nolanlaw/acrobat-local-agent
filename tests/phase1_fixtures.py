"""Synthetic PDF and ephemeral certificate material for Phase 1 tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pikepdf as pk
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter


def fonts():
    return pk.Dictionary(Font=pk.Dictionary(F1=pk.Dictionary(
        Type=pk.Name.Font, Subtype=pk.Name.Type1, BaseFont=pk.Name.Helvetica
    )))


def page_with_content(pdf, data):
    page = pdf.add_blank_page(page_size=(420, 360))
    page.obj.Resources = fonts()
    page.obj.Contents = pdf.make_stream(data)
    return page


def form(pdf, data, bbox=(0, -10, 390, 40)):
    return pdf.make_stream(data, Type=pk.Name.XObject, Subtype=pk.Name.Form, BBox=pk.Array(bbox), Resources=fonts())


def simple_pdf(path, data=b"BT /F1 16 Tf 24 290 Td (PHASE BASELINE) Tj ET"):
    with pk.Pdf.new() as pdf:
        page_with_content(pdf, data)
        pdf.save(path, fix_metadata_version=False, compress_streams=False)
    return path


def update_page_contents(source, output, content):
    with source.open("rb") as stream, output.open("wb") as result:
        writer = IncrementalPdfFileWriter(stream)
        reference, _ = writer.find_page_for_modification(0)
        page = reference.get_object()
        page[generic.pdf_name("/Contents")] = writer.add_object(generic.StreamObject(stream_data=content))
        writer.mark_update(reference)
        writer.write(result)


def make_layers(pdf):
    visible = pdf.make_indirect(pk.Dictionary(Type=pk.Name.OCG, Name=pk.String("Visible blueprint")))
    hidden = pdf.make_indirect(pk.Dictionary(Type=pk.Name.OCG, Name=pk.String("Hidden working layer")))
    pdf.Root.OCProperties = pk.Dictionary(
        OCGs=pk.Array([visible, hidden]),
        D=pk.Dictionary(BaseState=pk.Name.ON, ON=pk.Array([visible]), OFF=pk.Array([hidden]),
                        Order=pk.Array([visible, hidden])),
    )
    return pk.Dictionary(Visible=visible, Hidden=hidden)


def certificate_files(directory: Path):
    now = datetime.now(timezone.utc)

    def make_certificate(cn, key, issuer_cert=None, issuer_key=None, *, ca=False, tsa=False):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        builder = (x509.CertificateBuilder().subject_name(name)
                   .issuer_name(name if issuer_cert is None else issuer_cert.subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=7))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.KeyUsage(
                       digital_signature=not ca, content_commitment=not ca and not tsa, key_encipherment=False,
                       data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                       encipher_only=False, decipher_only=False,
                   ), critical=True))
        if issuer_key is not None:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
            )
        if tsa:
            builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        return builder.sign(issuer_key or key, hashes.SHA256())

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = make_certificate("Phase 1 Offline Test Root", root_key, ca=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer = make_certificate("Phase 1 PDF Test Signer", key, root, root_key)
    tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tsa = make_certificate("Phase 1 Offline Timestamp Authority", tsa_key, root, root_key, tsa=True)
    bundle = {"root": directory / "test-root.pem", "certificate": directory / "test-signer.pem",
              "private_key": directory / "test-signer-key.pem", "pfx": directory / "test-signer.p12",
              "tsa_cert": tsa, "tsa_key": tsa_key}
    bundle["root"].write_bytes(root.public_bytes(serialization.Encoding.PEM))
    bundle["certificate"].write_bytes(signer.public_bytes(serialization.Encoding.PEM))
    bundle["private_key"].write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    bundle["pfx"].write_bytes(pkcs12.serialize_key_and_certificates(
        b"phase1-test", key, signer, [root], serialization.BestAvailableEncryption(b"fixture-passphrase")
    ))
    return bundle
