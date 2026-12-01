# ttfb_ulang_win.py
# Semua PCAP : py ttfb_ulang_win.py <folder results\pcap> <output.csv>
# Satu PCAP  : py ttfb_ulang_win.py --satu <file.pcap> --port 4433
# Opsi       : --tshark "C:\Program Files\Wireshark\tshark.exe"   --workers 4
import argparse, csv, os, shutil, statistics, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PORT = {"A": 4433, "B": 4434, "C": 4435}
KONDISI = ("ideal", "edge_loss0", "edge", "edge_loss3")
NST_LEN = 79          # panjang satu record NewSessionTicket (byte) pada data ini
TSHARK = None


def cari_tshark(arg):
    for p in (arg, shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"):
        if p and os.path.exists(p):
            return p
    sys.exit("tshark tidak ditemukan. Pasang Wireshark atau isi --tshark.")


def query(pcap, flt, fields, keylog):
    # Sama dengan _tshark_query di benchmark.py
    cmd = [TSHARK, "-r", str(pcap)]
    if keylog and os.path.exists(keylog):
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    cmd += ["-Y", flt, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return [ln.strip().split("\t") for ln in out.stdout.strip().splitlines()]


def ukur(pcap, port, q=None):
    q = q or query
    key = str(Path(pcap).with_suffix(".keylog"))
    ch = [float(r[0]) for r in q(pcap, f"tls.handshake.type == 1 and tcp.dstport == {port}",
                                 ["frame.time_epoch"], key) if r and r[0].strip()]
    srv = []
    for r in q(pcap, f"tcp.srcport == {port} and tcp.len > 0",
               ["frame.number", "frame.time_epoch", "tcp.len", "tls.handshake.type"], key):
        if len(r) < 3 or not r[0].strip():
            continue
        tipe = set(r[3].split(",")) if len(r) > 3 and r[3].strip() else set()
        srv.append((int(r[0]), float(r[1]), int(r[2]), tipe))
    retx = {int(r[0]) for r in q(pcap, f"tcp.srcport == {port} and tcp.analysis.retransmission",
                                 ["frame.number"], key) if r and r[0].strip()}
    fin = [(ts, n) for n, ts, _, t in srv if "20" in t]
    if not ch:
        return {"catatan": "ClientHello tidak ditemukan"}
    if not fin:
        return {"catatan": "Finished server tidak ditemukan (cek keylog)"}
    t0, fin_n = min(ch), min(fin)[1]
    sesudah = [s for s in srv if s[0] > fin_n]
    lama = [ts for _, ts, _, _ in sesudah]                       # metode lama benchmark.py
    baru = [ts for n, ts, _, t in sesudah if "4" not in t and n not in retx]
    nst = [ln for _, _, ln, t in sesudah if "4" in t]
    hasil = {
        "ttfb_ms_lama": (min(lama) - t0) * 1000 if lama else None,
        "ttfb_ms_baru": (min(baru) - t0) * 1000 if baru else None,
        "nst_curiga": int((not nst) or any(ln % NST_LEN for ln in nst)),
        "catatan": "",
        "_detail": (t0, fin_n, sesudah, retx),
    }
    if not baru:
        hasil["catatan"] = "Segmen respons tidak ditemukan"
    return hasil


def satu(pcap, port):
    h = ukur(pcap, port)
    if "_detail" not in h:
        print(h["catatan"]); return
    t0, fin_n, sesudah, retx = h["_detail"]
    print(f"Frame Finished server: {fin_n}")
    print("Segmen server setelah Finished (frame, t ms, tcp.len, tipe handshake, retransmisi):")
    for n, ts, ln, t in sesudah[:8]:
        print(f"  {n:5d}  {(ts - t0) * 1000:9.4f}  {ln:5d}  {','.join(sorted(t)) or '-':6s}  {'ya' if n in retx else ''}")
    print(f"TTFB lama : {h['ttfb_ms_lama']:.4f} ms")
    print(f"TTFB baru : {h['ttfb_ms_baru']:.4f} ms")
    print(f"nst_curiga: {h['nst_curiga']}")


def kerjakan(item):
    sc, kond, pcap = item
    try:
        h = ukur(pcap, PORT[sc])
    except Exception as e:
        h = {"catatan": f"error: {e}"}
    return sc, kond, pcap.stem, h


def main():
    global TSHARK
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", nargs="?")
    ap.add_argument("output", nargs="?")
    ap.add_argument("--satu")
    ap.add_argument("--port", type=int)
    ap.add_argument("--tshark")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    TSHARK = cari_tshark(a.tshark)
    print("tshark:", TSHARK)

    if a.satu:
        satu(a.satu, a.port); return
    if not (a.folder and a.output):
        ap.error("isi <folder results\\pcap> dan <output.csv>, atau pakai --satu")

    root = Path(a.folder)
    items = [(sc, k, p) for sc in PORT for k in KONDISI
             for p in sorted((root / f"sc{sc}" / k).glob("*.pcap"))]
    print(f"{len(items)} file PCAP ditemukan. Memproses...")
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        hasil = list(ex.map(kerjakan, items))

    kolom = ["scenario", "network", "iteration", "ttfb_ms_lama", "ttfb_ms_baru", "nst_curiga", "catatan"]
    with open(a.output, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(kolom)
        for sc, k, it, h in hasil:
            w.writerow([sc, k, it] + [h.get(c, "") if h.get(c) is not None else "" for c in kolom[3:]])

    print(f"\n{'Grup':16s} {'n':>4s} {'gagal':>5s} {'curiga':>6s} {'med lama':>9s} {'med baru':>9s} {'med sel':>8s} {'max sel':>8s}")
    for sc in PORT:
        for k in KONDISI:
            g = [h for s, kk, it, h in hasil if s == sc and kk == k and it.startswith("data-")]
            ok = [h for h in g if h.get("ttfb_ms_lama") is not None and h.get("ttfb_ms_baru") is not None]
            if not g:
                continue
            sel = [h["ttfb_ms_baru"] - h["ttfb_ms_lama"] for h in ok]
            cur = sum(h.get("nst_curiga", 0) for h in g)
            if ok:
                print(f"{sc + ' ' + k:16s} {len(ok):4d} {len(g) - len(ok):5d} {cur:6d} "
                      f"{statistics.median(h['ttfb_ms_lama'] for h in ok):9.3f} "
                      f"{statistics.median(h['ttfb_ms_baru'] for h in ok):9.3f} "
                      f"{statistics.median(sel):8.3f} {max(sel):8.3f}")
            else:
                print(f"{sc + ' ' + k:16s} {0:4d} {len(g):5d} {cur:6d}   (tidak ada yang berhasil)")
    print(f"\nHasil ditulis ke {a.output}")


if __name__ == "__main__":
    main()