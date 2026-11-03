from collections.abc import Callable

#
from ... import model_options as MO
from ...component import (
    I_CVL,
    ConstXOR_CVL,
    PermuteLayer_CVL,
    SBox_CVL,
)

#
from ..core import SPECIAL_NODE_T
from ..tools import _get_divide_factor, _identity_table, _wordcoarse_perm_table

#
from .core import MILPContext

# [ Bit Permutations ]---------------------------------------------- *)


def _encode_permutation_milp(table: tuple[int], ctx: MILPContext) -> None:
    for i, pi in enumerate(table):
        # note: lhs vs. rhs ordering matters, produces different
        # results if swapped;
        # -> make sure the translation of these parts is literal for
        #    regression testing
        ctx.model.add_constraint(ctx.OUT[pi] == ctx.IN[i])


# ----------------------------------------------------------------- *)


def encode_special_node(component: SPECIAL_NODE_T, ctx: MILPContext) -> None:

    divide_by = _get_divide_factor(component, ctx.options)
    _encode_permutation_milp(_identity_table(component.input_length // divide_by), ctx)


def encode_id(component: I_CVL, ctx: MILPContext) -> None:

    divide_by = _get_divide_factor(component, ctx.options)
    _encode_permutation_milp(_identity_table(component.input_length // divide_by), ctx)


def encode_const_xor(component: ConstXOR_CVL, ctx: MILPContext) -> None:

    divide_by = _get_divide_factor(component, ctx.options)
    _encode_permutation_milp(_identity_table(component.input_length // divide_by), ctx)


def _encode_permute_layer(
    encode_linear_f: Callable, component: PermuteLayer_CVL, ctx: MILPContext
) -> None:
    wc = component.word_coarseness
    gran = ctx.options.granularity

    if gran == MO.GRANULARITY.WORDWISE and wc != component.wordsize:
        encode_linear_f(component, ctx)
        return

    table = (
        _wordcoarse_perm_table(component.perm, wc)
        if gran == MO.GRANULARITY.BITWISE
        else tuple(range(component.input_length // wc))
    )
    _encode_permutation_milp(table, ctx)


def encode_sbox_wordwise(component: SBox_CVL, ctx: MILPContext):

    # if ctx.options.granularity == MO.GRANULARITY.WORDWISE:
    # wordsize is set externally in wordbasedcipher.add_subcipher
    for i in range(component.input_length // component.wordsize):
        ctx.model.add_constraint(ctx.OUT[i] == ctx.IN[i])
        ctx.objective.append((-1, ctx.model.vars["IN"].get_index(i)))
