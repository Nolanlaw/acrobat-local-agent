"""Synthetic fixtures and readback shared by the tests and AcrobatProBench."""

from contextlib import closing
from pathlib import Path
from queue import Queue
from threading import Thread
from uuid import uuid4

import pikepdf as pk
from PIL import Image

from tests.phase1_fixtures import page_with_content


SEQU_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "phase23" / "sequ"
CONVERSION_TEXT = ("EXPORT CHECK 0009", "SECOND PAGE")
ACCESSIBILITY_DEFECTS = {
    "DOCUMENT_NOT_MARKED", "DOCUMENT_LANGUAGE_MISSING_OR_INVALID", "XMP_TITLE_MISSING",
    "DISPLAY_DOCUMENT_TITLE_DISABLED", "FIGURE_ALT_MISSING",
    "FIGURE_ALTERNATIVE_OR_REPLACEMENT_MISSING", "HEADING_LEVEL_SKIPPED", "TABLE_HEADER_MISSING",
}
ACCESSIBILITY_FIX = {
    "language": "en-US", "title": "Accessible fixture", "marked": True, "display_document_title": True,
    "figure_alt": {"3": "A filled square"}, "heading_levels": {"2": 2}, "table_headers": {"4.1.1": "Column"},
}


def multipage_pdf(path, texts=CONVERSION_TEXT):
    with pk.Pdf.new() as pdf:
        for text in texts:
            page_with_content(pdf, b"BT /F1 16 Tf 24 285 Td (" + text.encode("ascii") + b") Tj ET")
        pdf.save(path)
    return path


def read_export(path, target):
    """Open the published file independently of the converter and return its content."""
    if target == "docx":
        from docx import Document

        return tuple(p.text for p in Document(path).paragraphs if p.text.strip())
    if target == "xlsx":
        from openpyxl import load_workbook

        with closing(load_workbook(path, read_only=True)) as book:
            return tuple((sheet.title, sheet["A1"].value, sheet["A1"].data_type) for sheet in book.worksheets)
    if target == "pptx":
        from pptx import Presentation

        return tuple(tuple(shape.text for shape in slide.shapes if shape.has_text_frame)
                     for slide in Presentation(path).slides)
    if target == "png":
        with Image.open(path) as image:
            return image.format, image.size, image.convert("L").getextrema()
    raise ValueError(target)


def defective_tagged_pdf(path):
    """Consistent marked-content references with deliberately incomplete authoring."""
    with pk.Pdf.new() as pdf:
        page = page_with_content(pdf, b"""
            /H1 <</MCID 0>> BDC BT /F1 18 Tf 24 300 Td (Document) Tj ET EMC
            /H3 <</MCID 1>> BDC BT /F1 14 Tf 24 265 Td (Section) Tj ET EMC
            /Figure <</MCID 2>> BDC 24 200 30 30 re f EMC
            /TD <</MCID 3>> BDC BT /F1 12 Tf 24 170 Td (Column) Tj ET EMC
        """)
        root = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructTreeRoot))

        def element(role, parent, *, children=None):
            obj = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructElem, S=pk.Name("/" + role), P=parent))
            if children is not None:
                obj.K = children
            return obj

        heading = element("H1", root, children=0)
        skipped = element("H3", root, children=1)
        figure = element("Figure", root, children=2)
        table = element("Table", root)
        row = element("TR", table)
        cell = element("TD", row, children=3)
        row.K = cell
        table.K = row
        leaves = [heading, skipped, figure, cell]
        for leaf in leaves:
            leaf.Pg = page.obj
        page.obj.StructParents = 0
        root.K = pk.Array([heading, skipped, figure, table])
        root.ParentTree = pk.Dictionary(Nums=pk.Array([0, pk.Array(leaves)]))
        root.ParentTreeNextKey = 1
        pdf.Root.StructTreeRoot = root
        pdf.save(path)
    return path


def loopback_exchange(message, timeout, *, respond):
    """Serve one production client exchange on a unique local Windows pipe."""
    import pywintypes
    import win32event
    import win32file
    import win32pipe
    import winerror

    from bridge.native_api_pipe import PIPE_PREFIX, REPLY, REQUEST, exchange_named_pipe

    name = PIPE_PREFIX + "AcrobatLocalAgent.fixture." + uuid4().hex
    handle = win32pipe.CreateNamedPipe(
        name, win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
        win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_REJECT_REMOTE_CLIENTS,
        1, REPLY.size, REQUEST.size, 0, None,
    )
    result = Queue()

    def finish_io(function, *, accepting=False):
        pending = pywintypes.OVERLAPPED()
        pending.hEvent = win32event.CreateEvent(None, True, False, None)
        try:
            status = function(pending)
            if accepting and status == winerror.ERROR_PIPE_CONNECTED:
                return 0
            if status == winerror.ERROR_IO_PENDING:
                if win32event.WaitForSingleObject(pending.hEvent, 5000) != win32event.WAIT_OBJECT_0:
                    win32file.CancelIo(handle)
                    try:
                        win32file.GetOverlappedResult(handle, pending, True)
                    except pywintypes.error:
                        pass
                    raise TimeoutError("Fixture Named Pipe did not complete")
            elif status != 0:
                raise OSError(f"Fixture Named Pipe status {status}")
            return win32file.GetOverlappedResult(handle, pending, False)
        finally:
            pending.hEvent.Close()

    def serve():
        try:
            finish_io(lambda operation: win32pipe.ConnectNamedPipe(handle, operation), accepting=True)
            buffer = win32file.AllocateReadBuffer(REQUEST.size)
            size = finish_io(lambda operation: win32file.ReadFile(handle, buffer, operation)[0])
            reply = respond(bytes(buffer[:size]))
            if reply is not None:
                finish_io(lambda operation: win32file.WriteFile(handle, reply, operation)[0])
            result.put(None)
        except Exception as error:
            result.put(error)

    thread = Thread(target=serve, name="acrobat-fixture-pipe")
    thread.start()
    try:
        reply = exchange_named_pipe(message, timeout, name=name)
        error = result.get(timeout=6)
        if error is not None:
            raise AssertionError("Fixture Named Pipe server failed") from error
        return reply
    finally:
        thread.join(6)
        handle.Close()
        if thread.is_alive():
            raise AssertionError("Fixture Named Pipe server failed to stop")
