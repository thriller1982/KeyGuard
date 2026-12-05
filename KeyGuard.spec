# -*- mode: python ; coding: utf-8 -*-


_EXCLUDED_MODULES = [
    'PySide6.QtNetwork',
    'PySide6.QtQml',
    'PySide6.QtQuick',
    'PySide6.QtQuickWidgets',
    'PySide6.QtOpenGL',
    'PySide6.QtOpenGLWidgets',
    'PySide6.QtSvg',
    'PySide6.QtSvgWidgets',
    'PySide6.QtPdf',
    'PySide6.QtPdfWidgets',
    'PySide6.QtVirtualKeyboard',
    'tkinter',
    'unittest',
    'pytest',
    'pydoc',
    'sqlite3',
]

_EXCLUDED_QT_DLL_PREFIXES = (
    'opengl32sw.dll',
    'qt6quick',
    'qt6qml',
    'qt6pdf',
    'qt6opengl',
    'qt6network',
    'qtnetwork.pyd',
    'qt6svg',
    'qt6virtualkeyboard',
)

_KEEP_TRANSLATIONS = {
    'qt_zh_cn.qm',
    'qtbase_zh_cn.qm',
    'qt_en.qm',
    'qtbase_en.qm',
}


def _keep_binary(entry):
    norm = entry[0].replace('\\', '/').lower()
    basename = norm.rsplit('/', 1)[-1]
    if basename.startswith(_EXCLUDED_QT_DLL_PREFIXES):
        return False
    if 'pyside6/plugins/platforms/' in norm and basename != 'qwindows.dll':
        return False
    if 'pyside6/plugins/imageformats/' in norm and basename != 'qico.dll':
        return False
    if any(
        folder in norm
        for folder in (
            'pyside6/plugins/tls/',
            'pyside6/plugins/networkinformation/',
            'pyside6/plugins/iconengines/',
            'pyside6/plugins/generic/',
            'pyside6/plugins/platforminputcontexts/',
        )
    ):
        return False
    return True


def _keep_data(entry):
    norm = entry[0].replace('\\', '/').lower()
    if 'pyside6/translations/' in norm:
        basename = norm.rsplit('/', 1)[-1]
        return basename in _KEEP_TRANSLATIONS
    return True


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('icon.ico', '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=_EXCLUDED_MODULES,
    noarchive=False,
    optimize=2,
)

a.binaries = [b for b in a.binaries if _keep_binary(b)]
a.datas = [d for d in a.datas if _keep_data(d)]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='KeyGuard',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['icon.ico'],
    version='version_info.txt',
)
