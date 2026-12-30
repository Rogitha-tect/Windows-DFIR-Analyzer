
from pathlib import Path
from time import perf_counter

from parsers.evtx_parser import parse_evtx
from parsers.event_normalizer import normalize_events

files = list(Path("storage/evidence").rglob("*.evtx"))

if not files:
    print("No EVTX evidence file found.")
    raise SystemExit

file_path = files[0]

print("Testing:", file_path, flush=True)

start = perf_counter()

print("\nSTEP 1: Starting EVTX parsing...", flush=True)

parsed_data = parse_evtx(str(file_path))

parse_time = perf_counter() - start

print("Parsing completed!", flush=True)
print("Total events:", parsed_data["total_events"])
print("Parsing errors:", parsed_data["error_count"])
print("Parsing time:", round(parse_time, 2), "seconds")

print("\nSTEP 2: Starting normalization...", flush=True)

normal_start = perf_counter()

normalized = normalize_events(parsed_data["events"])

normal_time = perf_counter() - normal_start

print("Normalization completed!", flush=True)
print("Normalized events:", len(normalized))
print("Normalization time:", round(normal_time, 2), "seconds")

print("\n-----------------------------")
print("DIAGNOSTIC SUMMARY")
print("-----------------------------")
print("Parsing:", round(parse_time, 2), "seconds")
print("Normalization:", round(normal_time, 2), "seconds")
print("Total:", round(parse_time + normal_time, 2), "seconds")
