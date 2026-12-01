# gabung_ttfb.py
# Pakai: py gabung_ttfb.py <results_combined_xxx.csv> <ttfb_ulang.csv> <output_baru.csv>
import sys
import pandas as pd

hasil = pd.read_csv(sys.argv[1])
ulang = pd.read_csv(sys.argv[2])
kunci = ["scenario", "network", "iteration"]
m = hasil.merge(ulang[kunci + ["ttfb_ms_lama", "ttfb_ms_baru", "nst_curiga"]],
                on=kunci, how="left", validate="one_to_one")

ada = m["ttfb_ms"].notna()
selisih = (m.loc[ada, "ttfb_ms"] - m.loc[ada, "ttfb_ms_lama"]).abs()
tidak_cocok = m.loc[ada][(selisih >= 0.001) | selisih.isna()]
tanpa_baru = m[ada & m["ttfb_ms_baru"].isna()]
curiga = m[m["nst_curiga"] == 1]

print("Jumlah baris CSV               :", len(m))
print("Maks |ttfb_ms - ttfb_ms_lama|  :", selisih.max(), "ms (harus < 0.001)")
print("Baris tidak cocok / tak terukur:", len(tidak_cocok))
print("Baris tanpa TTFB baru          :", len(tanpa_baru))
print("Baris nst_curiga               :", len(curiga))
for judul, df in (("TIDAK COCOK", tidak_cocok), ("TANPA TTFB BARU", tanpa_baru), ("NST CURIGA", curiga)):
    if len(df):
        print(f"\n{judul}:")
        print(df[kunci + ["ttfb_ms", "ttfb_ms_lama", "ttfb_ms_baru"]].to_string(index=False))

if len(tidak_cocok) or len(tanpa_baru) or len(curiga):
    sys.exit("\nValidasi GAGAL. Tidak ada file yang ditulis. Kirim keluaran ini dulu.")

m["ttfb_ms"] = m["ttfb_ms_baru"]
m.drop(columns=["ttfb_ms_lama", "ttfb_ms_baru", "nst_curiga"]).to_csv(sys.argv[3], index=False)
print(f"\nValidasi lolos. CSV baru ditulis ke {sys.argv[3]} (CSV lama tidak diubah).")