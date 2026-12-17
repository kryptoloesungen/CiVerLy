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

import namespace
from rich.console import Console
from verify_config import MOS

from civerly import model_options as MO
from civerly.component import Component


def main():

    printer = Console().print

    tmppath = Path("./tmp/")
    storage = Path("./verification/")

    OVERWRITE = True
    if OVERWRITE:
        shutil.rmtree(str(storage), ignore_errors=True)
        storage.mkdir()

    for idx, vu in enumerate(MOS):
        comp: Component = vu.constructor(**vu.constructor_args)
        ct = type(comp)
        ctn = ct.__name__
        printer(comp)
        for optidx, options in enumerate(vu.options):
            encoders = namespace.get_encoder(comp, MO.MODEL_OPTIONS(**options))
            mo = MO.MODEL_OPTIONS(**options, encoders=encoders, path=tmppath)

            mo_file = str(storage / f"MO.{idx}.{optidx}.{ctn}.pickle")
            st_file = str(storage / f"{idx}.{optidx}.{ctn}.json")
            with Path(st_file).open("w") as f:
                if not Path(st_file).exists() or OVERWRITE:
                    c_model = comp.model(mo)
                    c_model, c_objective = comp.ctx.model, comp.objective
                    s = c_model.to_dict()
                    s["sum_arr"] = c_objective
                    s["mo_file"] = mo_file
                    f.write(json.dumps(s))

            with Path(mo_file).open("wb") as f:
                pickle.Pickler(f).dump(mo)


if __name__ == "__main__":
    main()
