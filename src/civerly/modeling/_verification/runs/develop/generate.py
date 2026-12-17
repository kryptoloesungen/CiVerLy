# fmt: off
#
r"""°°°
# Prep
°°°"""
#|%%--%%| <Y6Bh7gd7q3|GoP7rFeAfU>
# fmt: on
import json
import pickle
import shutil
from pathlib import Path

from rich.console import Console
from verify_config import MOS

from civerly import model_options as MO

#|%%--%%| <GoP7rFeAfU|lVCgAKyZYt>
r"""°°°
# Simple regression tests
°°°"""
#|%%--%%| <lVCgAKyZYt|4Assb6oahS>


def main():

    printer = Console().print

    tmppath = Path("./tmp/")
    storage = Path("./verification/")

    shutil.rmtree(str(storage), ignore_errors=True)
    storage.mkdir()

    OVERWRITE = True
    for idx, vu in enumerate(MOS):
        comp = vu.constructor(**vu.constructor_args)
        ct = type(comp).__name__
        printer(comp)
        shutil.rmtree(str(tmppath), ignore_errors=True)
        tmppath.mkdir()
        for optidx, options in enumerate(vu.options):
            mo = MO.MODEL_OPTIONS(**options, path=tmppath)
            mo_file = str(storage / f"MO.{idx}.{optidx}.{ct}.pickle")
            st_file = str(storage / f"{idx}.{optidx}.{ct}.json")
            with Path(st_file).open("w") as f:
                if not Path(st_file).exists() or OVERWRITE:
                    c_model = comp.model(mo)
                    c_objective = getattr(
                        comp, f"sum_arr_{str(mo.optimization.name).lower()}"
                    )
                    s = c_model.to_dict()
                    s["sum_arr"] = c_objective
                    s["mo_file"] = mo_file
                    f.write(json.dumps(s))

            with Path(mo_file).open("wb") as f:
                pickle.Pickler(f).dump(mo)


if __name__ == "__main__":
    main()
