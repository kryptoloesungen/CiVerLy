from ...component import (
    I_CVL,
    ConstXOR_CVL,
    PermuteLayer_CVL,
)
from ..core import SPECIAL_NODE_T
from ..tools import _identity_table, _wordcoarse_perm_table

#
from .core import SATContext
from .tools import (
    _encode_permutation_sat,
)

# ----------------------------------------------------------------- *)


def encode_special_node(component: SPECIAL_NODE_T, ctx: SATContext) -> None:
    _encode_permutation_sat(_identity_table(component.input_length), ctx)


def encode_id(component: I_CVL, ctx: SATContext) -> None:
    _encode_permutation_sat(_identity_table(component.input_length), ctx)


def encode_const_xor(component: ConstXOR_CVL, ctx: SATContext) -> None:
    _encode_permutation_sat(_identity_table(component.input_length), ctx)


def encode_permute_layer(component: PermuteLayer_CVL, ctx: SATContext) -> None:
    wc = component.word_coarseness
    table = _wordcoarse_perm_table(component.perm, wc)
    _encode_permutation_sat(table, ctx)
