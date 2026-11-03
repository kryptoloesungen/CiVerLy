"""Constraint generation for CiVerLy."""

from ..component import (
    AND_CVL,
    C_CVL,
    I_CVL,
    ROT_AND_CVL,
    XOR_CVL,
    ConstXOR_CVL,
    LinearLayer_CVL,
    ModAdd_CVL,
    PermuteLayer_CVL,
    SBox_CVL,
)
from . import core, milp, sat, tools
from .core import encode

__all__ = ["core", "encode", "tools"]

DEFAULT_SAT = {
    I_CVL: sat.differential.encode_id,
    C_CVL: sat.differential.encode_const,
    ConstXOR_CVL: sat.differential.encode_const_xor,
    XOR_CVL: sat.differential.encode_xor,
    ModAdd_CVL: sat.differential.encode_mod_add,
    AND_CVL: sat.differential.encode_and_espresso,
    LinearLayer_CVL: sat.differential.encode_linear_more_dummies,
    PermuteLayer_CVL: sat.differential.encode_permute_layer,
    SBox_CVL: sat.differential.encode_sbox_espresso,
    ROT_AND_CVL: sat.differential.encode_rot_and,
}


DEFAULT_MILP = {
    I_CVL: milp.differential.encode_id,
    C_CVL: milp.differential.encode_const,
    ConstXOR_CVL: milp.differential.encode_const_xor,
    XOR_CVL: milp.differential.encode_xor,
    LinearLayer_CVL: milp.differential.encode_linear_more_dummies,
    PermuteLayer_CVL: milp.differential.encode_permute_layer_branch_number,
    SBox_CVL: milp.differential.encode_sbox_espresso,
}
