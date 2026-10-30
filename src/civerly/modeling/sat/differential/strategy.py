from functools import cache, partial

#
from ....component import (
    C_CVL,
    XOR_CVL,
    ModAdd_CVL,
)

#
from ...tools import (
    _build_differential_equations,
    _get_transition_table_differential,
)

#
from ..core import _AND_SBOX, SATContext
from ..strategy import (
    encode_const_xor,  # noqa: F401
    encode_id,  # noqa: F401
    encode_permute_layer,  # noqa: F401
)
from ..tools import (
    _encode_abg_helper,
    _encode_and,
    _encode_linear_layer,
    _encode_sbox_direct,
    _encode_sbox_espresso,
    _encode_xor_dummies_differential,
    _encode_xor_equations,
    _parity_three_xor,
    _precompute_one_bit_and,
)

# [ C_CVL ]--------------------------------------------------------- *)


def encode_const(component: C_CVL, ctx: SATContext) -> None:
    for variable in ctx.OUT:
        ctx.model.add_clause((-variable,))


# [ XOR_CVL ]------------------------------------------------------- *)


def encode_xor(component: XOR_CVL, ctx: SATContext) -> None:
    equations = _parity_three_xor(component.word_length, ctx.IN, ctx.OUT)
    _encode_xor_equations(ctx, equations)


# [ LinearLayer_CVL ]----------------------------------------------- *)
#
# the goal here is to remove both the Linear vs Differential options
# and to remove Exclude odd vs More dummies options
#
# Since most of the code is the same, right now it is all done with
# a bunch of function call which barely differe from one another,
# so we could think of a better way of implementing it here *shrug*
#


encode_linear_exclude_odd = partial(
    _encode_linear_layer,
    _build_differential_equations,  # build_equations function argument
    _encode_xor_equations,  # encode_equations function argument
)
encode_linear_more_dummies = partial(
    _encode_linear_layer,
    _build_differential_equations,  # build_equations function argument
    _encode_xor_dummies_differential,  # encode_equations function argument
)

# [ SBox_CVL ]------------------------------------------------------ *)


encode_sbox_direct = partial(_encode_sbox_direct, _get_transition_table_differential)
encode_sbox_espresso = partial(
    _encode_sbox_espresso, _get_transition_table_differential
)

# [ AND_CVL ]------------------------------------------------------- *)


# precomputed
@cache
def _get_and_model():
    return _precompute_one_bit_and(*_get_transition_table_differential(_AND_SBOX))


encode_and = partial(_encode_and, _get_and_model)


# [ ModAdd_CVL ]---------------------------------------------------- *)


def encode_mod_add(component: ModAdd_CVL, ctx: SATContext) -> None:
    n = component.word_length
    alpha, beta, gamma, PROB = _encode_abg_helper(ctx, n)

    # NOTE that alpha[n-1] is LSB and alpha[0] is MSB
    # Clauses for ModAdd (excluding LSB)
    for i in range(n - 1):
        ctx.model.add_clause(
            (alpha[i], beta[i], -gamma[i], alpha[i + 1], beta[i + 1], gamma[i + 1])
        )
        ctx.model.add_clause(
            (alpha[i], -beta[i], gamma[i], alpha[i + 1], beta[i + 1], gamma[i + 1])
        )
        ctx.model.add_clause(
            (-alpha[i], beta[i], gamma[i], alpha[i + 1], beta[i + 1], gamma[i + 1])
        )
        ctx.model.add_clause(
            (-alpha[i], -beta[i], -gamma[i], alpha[i + 1], beta[i + 1], gamma[i + 1])
        )
        ctx.model.add_clause(
            (alpha[i], beta[i], gamma[i], -alpha[i + 1], -beta[i + 1], -gamma[i + 1])
        )
        ctx.model.add_clause(
            (alpha[i], -beta[i], -gamma[i], -alpha[i + 1], -beta[i + 1], -gamma[i + 1])
        )
        ctx.model.add_clause(
            (-alpha[i], beta[i], -gamma[i], -alpha[i + 1], -beta[i + 1], -gamma[i + 1])
        )
        ctx.model.add_clause(
            (-alpha[i], -beta[i], gamma[i], -alpha[i + 1], -beta[i + 1], -gamma[i + 1])
        )

    ctx.model.add_clause((alpha[n - 1], beta[n - 1], -gamma[n - 1]))
    ctx.model.add_clause((alpha[n - 1], -beta[n - 1], gamma[n - 1]))
    ctx.model.add_clause((-alpha[n - 1], beta[n - 1], gamma[n - 1]))
    ctx.model.add_clause((-alpha[n - 1], -beta[n - 1], -gamma[n - 1]))

    # encode probability
    # ---------------------------------------------------------------------------
    scale = 1 * 10**ctx.options.sat_precision
    for i in range(n - 1):
        ctx.model.add_clause((-alpha[i + 1], gamma[i + 1], PROB[i]))
        ctx.model.add_clause((beta[i + 1], -gamma[i + 1], PROB[i]))
        ctx.model.add_clause((alpha[i + 1], -beta[i + 1], PROB[i]))
        ctx.model.add_clause((alpha[i + 1], beta[i + 1], gamma[i + 1], -PROB[i]))
        ctx.model.add_clause((-alpha[i + 1], -beta[i + 1], -gamma[i + 1], -PROB[i]))
        ctx.objective.append((scale, PROB[i]))
    # ---------------------------------------------------------------------------
