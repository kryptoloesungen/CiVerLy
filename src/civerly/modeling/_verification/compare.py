import json
import pickle
from pathlib import Path

from compare_models import compare_models
from more_itertools import partition
from rich.console import Console

printer = Console().print


def get_dict(file):
    with file.open("rb") as f:
        d = json.load(f)
        d, selected = map(
            dict, partition(lambda item: item[0] in {"sum_arr", "mo_file"}, d.items())
        )
        key = "clauses" if "clauses" in d else "constraints"
        with (file.parent.parent / selected["mo_file"]).open("rb") as F:
            mo = pickle.Unpickler(F).load()
            return (d[key], mo, key)


#|%%--%%| <ZCGCB1uiqE|JHGFPA8u4W>


oripath = Path("./runs/develop")
refpath = Path("./runs/refactor")
storage_ori = (oripath / "verification").absolute()
storage_ref = (refpath / "verification").absolute()


for file_ref, file_ori in zip(storage_ref.glob("*.json"), storage_ori.glob("*.json")):  # noqa: B905
    ref, mo_ref, key_ref = get_dict(file_ref.absolute())
    ori, mo_ori, key_ori = get_dict(file_ori.absolute())

    if not compare_models(ref, ori, None, None, mo_ref.optimization):
        k = ", ".join(c.__name__ for c in mo_ref.encoders)
        raise RuntimeError(f"Differing models with encoders {k}")
    # else:
    #     print("guess who's paranoid")
