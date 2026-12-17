from .. import modeling
from .. import model_options as MO
from ..component import (
    I_CVL,
    C_CVL,
    XOR_CVL,
    ConstXOR_CVL,
    ModAdd_CVL,
    AND_CVL,
    LinearLayer_CVL,
    PermuteLayer_CVL,
    SBox_CVL,
    ROT_AND_CVL,
)
from ..modeling import SPECIAL_NODE_T
from dataclasses import asdict


def get_namespace(mo: MO.MODEL_OPTIONS) -> object:
    backend = getattr(modeling, mo.optimization.name.lower())
    return getattr(backend, mo.cryptanalysis.name.lower())


ANNOTATIONS = {
    I_CVL: "id",
    C_CVL: "const",
    ConstXOR_CVL: "const_xor",
    XOR_CVL: "xor",
    ModAdd_CVL: "mod_add",
    AND_CVL: "and",
    LinearLayer_CVL: "linear",
    PermuteLayer_CVL: "permute_layer",
    SBox_CVL: "sbox",
    ROT_AND_CVL: "rot_and",
    SPECIAL_NODE_T: "special_node",
}

SB = MO.SBOX_MODELING
LL = MO.LINEAR_LAYER_MODELING

SB_SUFFIX = {
    SB.LOGICAL_COND: "_direct",
    SB.LOGICAL_COND_ESPRESSO: "_espresso",
    SB.CONVEX_HULL: "_convex_hull",
    SB.DISTORTED_BALL: "_distorted_ball",
    None: "",
}

LL_SUFFIX = {
    LL.EXCLUDE_ODD: "_exclude_odd",
    LL.MORE_DUMMIES: "_more_dummies",
    LL.CONVEX_HULL: "_convex_hull",
    LL.GENERALIZED_WORDWISE: "_generalised_wordwise",
    LL.BRANCH_NUMBER: "_branch_number",
    None: "",
}

METHODS = {
    SBox_CVL: lambda m: (
        "_wordwise"
        if m.granularity == MO.GRANULARITY.WORDWISE
        else SB_SUFFIX[m.sbox_modeling]
    ),
    LinearLayer_CVL: lambda m: LL_SUFFIX[m.linear_layer_modeling],
    PermuteLayer_CVL: lambda m: (
        ""
        if m.optimization == MO.OPTIMIZATION.SAT
        else LL_SUFFIX[m.linear_layer_modeling]
    ),
    AND_CVL: lambda m: {
        None: "",
        SB.LOGICAL_COND: "",
        SB.LOGICAL_COND_ESPRESSO: "_espresso",
    }[m.sbox_modeling],
}


def DEFAULT_SUFFIX_F(_):
    return ""


def get_encoder_name(T, mo):
    return "encode_" + ANNOTATIONS[T] + METHODS.get(T, DEFAULT_SUFFIX_F)(mo)


def get_encoder(T, mo):
    T = T if isinstance(T, type) else type(T)
    f = getattr(get_namespace(mo), get_encoder_name(T, mo))

    if T is ROT_AND_CVL:
        g = getattr(get_namespace(mo), get_encoder_name(AND_CVL, mo))
        return {T: f, AND_CVL: g}

    return {T: f}
