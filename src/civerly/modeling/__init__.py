"""Constraint generation for CiVerLy."""

from frozendict import frozendict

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
from ..model_options import CRYPTANALYSIS as ANALYSIS
from ..model_options import OPTIMIZATION
from . import core, milp, sat, tools
from .core import SPECIAL_NODE_T, encode

__all__ = ["core", "encode", "tools"]

DEFAULT_SAT_LINEAR = {
    I_CVL: sat.linear.encode_id,
    C_CVL: sat.linear.encode_const,
    ConstXOR_CVL: sat.linear.encode_const_xor,
    XOR_CVL: sat.linear.encode_xor,
    ModAdd_CVL: sat.linear.encode_mod_add,
    AND_CVL: sat.linear.encode_and_espresso,
    LinearLayer_CVL: sat.linear.encode_linear_more_dummies,
    PermuteLayer_CVL: sat.linear.encode_permute_layer,
    SBox_CVL: sat.linear.encode_sbox_espresso,
    ROT_AND_CVL: sat.linear.encode_rot_and,
    SPECIAL_NODE_T: sat.strategy.encode_special_node,
}
DEFAULT_SAT_LINEAR = frozendict(DEFAULT_SAT_LINEAR)

DEFAULT_SAT_DIFFERENTIAL = {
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
    SPECIAL_NODE_T: sat.strategy.encode_special_node,
}
DEFAULT_SAT_DIFFERENTIAL = frozendict(DEFAULT_SAT_DIFFERENTIAL)

DEFAULT_SAT = {
    ANALYSIS.LINEAR: DEFAULT_SAT_LINEAR,
    ANALYSIS.DIFFERENTIAL: DEFAULT_SAT_DIFFERENTIAL,
}
DEFAULT_SAT = frozendict(DEFAULT_SAT)

DEFAULT_MILP_LINEAR = {
    I_CVL: milp.linear.encode_id,
    C_CVL: milp.linear.encode_const,
    ConstXOR_CVL: milp.linear.encode_const_xor,
    XOR_CVL: milp.linear.encode_xor,
    LinearLayer_CVL: milp.linear.encode_linear_more_dummies,
    PermuteLayer_CVL: milp.linear.encode_permute_layer_branch_number,
    SBox_CVL: milp.linear.encode_sbox_espresso,
    SPECIAL_NODE_T: milp.strategy.encode_special_node,
}
DEFAULT_MILP_LINEAR = frozendict(DEFAULT_MILP_LINEAR)

DEFAULT_MILP_DIFFERENTIAL = {
    I_CVL: milp.differential.encode_id,
    C_CVL: milp.differential.encode_const,
    ConstXOR_CVL: milp.differential.encode_const_xor,
    XOR_CVL: milp.differential.encode_xor,
    LinearLayer_CVL: milp.differential.encode_linear_more_dummies,
    PermuteLayer_CVL: milp.differential.encode_permute_layer_branch_number,
    SBox_CVL: milp.differential.encode_sbox_espresso,
    SPECIAL_NODE_T: milp.strategy.encode_special_node,
}
DEFAULT_MILP_DIFFERENTIAL = frozendict(DEFAULT_MILP_DIFFERENTIAL)

DEFAULT_MILP = {
    ANALYSIS.LINEAR: DEFAULT_MILP_LINEAR,
    ANALYSIS.DIFFERENTIAL: DEFAULT_MILP_DIFFERENTIAL,
}
DEFAULT_MILP = frozendict(DEFAULT_MILP)


DEFAULTS = {OPTIMIZATION.MILP: DEFAULT_MILP, OPTIMIZATION.SAT: DEFAULT_SAT}
DEFAULTS = frozendict(DEFAULTS)
