# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('C:/Users/guoyu/lobsterai/NetOps/netops/scripts', 'netops/scripts'), ('C:/Users/guoyu/lobsterai/NetOps/netops/action_codes.json', 'netops'), ('C:/Users/guoyu/lobsterai/NetOps/netops/action_codes.example.json', 'netops'), ('C:/Users/guoyu/lobsterai/NetOps/netops/config.example.json', 'netops'), ('C:/Users/guoyu/lobsterai/NetOps/netops/schema', 'netops/schema'), ('C:/Users/guoyu/lobsterai/NetOps/packaging/netops.ico', 'netops')]
binaries = []
hiddenimports = ['netops.gui.app']
tmp_ret = collect_all('scapy')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['C:/Users/guoyu/lobsterai/NetOps/netops_gui_entry.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='NetOps',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='C:/Users/guoyu/lobsterai/NetOps/build/version_info.txt',
    icon=['C:/Users/guoyu/lobsterai/NetOps/packaging/netops.ico'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='NetOps',
)
