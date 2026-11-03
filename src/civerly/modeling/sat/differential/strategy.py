from functools import cache, partial

#
from ....component import AND_CVL, C_CVL, ROT_AND_CVL, XOR_CVL, ModAdd_CVL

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
    encode_special_node,  # noqa: F401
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
    _precompute_one_bit_and_espresso,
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


@cache
def _get_and_model_espresso():
    return _precompute_one_bit_and_espresso(
        *_get_transition_table_differential(_AND_SBOX)
    )


# precomputed
@cache
def _get_and_model():
    return _precompute_one_bit_and(*_get_transition_table_differential(_AND_SBOX))


encode_and = partial(_encode_and, _get_and_model)
encode_and_espresso = partial(_encode_and, _get_and_model_espresso)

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


# [ ROT_AND_CVL ]--------------------------------------------------- *)


def _build_rot_and_rel(component: ROT_AND_CVL) -> tuple[ROT_AND_CVL | tuple]:
    """nil"""

    from math import gcd

    n = component.word_length
    r = component.r

    d = gcd(r, n)
    if d == 1:
        return component, ()

    small_ra = ROT_AND_CVL(word_length=n // d, r=r // d, name="small_ra")
    wiring = tuple(tuple(d * j + i for j in range(n // d)) for i in range(d))

    return small_ra, wiring


def _encode_ra_gcd_1(small_ra: ROT_AND_CVL, ctx: SATContext) -> None:
    w = small_ra.word_length
    R = small_ra.r
    alpha, beta = ctx.IN, ctx.OUT

    varibits = [ctx.model.var() for _ in range(w)]
    doublebits = [ctx.model.var() for _ in range(w)]
    SUM_VAR = [ctx.model.var() for _ in range(w)]
    ALPHA_ALL_ONES = ctx.model.var()

    # If alpha = (1, ..., 1), set dummy-variable to 1
    ctx.model.add_clause(tuple([-alpha[i] for i in range(w)] + [ALPHA_ALL_ONES]))

    # NOTE: Forbid alpha = (1, ..., 1)
    # If the case alpha = (1, ..., 1) should be handled, remove the
    # constraint below and add the appropriate ones
    ###########################################
    ctx.model.add_clause((-ALPHA_ALL_ONES,))  #
    ###########################################
    scale = 1 * 10**ctx.options.sat_precision
    for i in range(w):
        # definition of varibits
        ctx.model.add_clause((-alpha[i], varibits[i]))
        ctx.model.add_clause((-alpha[(i + R) % w], varibits[i]))
        ctx.model.add_clause((alpha[i], alpha[(i + R) % w], -varibits[i]))

        # definition of doublebits
        ctx.model.add_clause((alpha[i], -doublebits[i]))  # ( a, -d)
        ctx.model.add_clause((-alpha[(i + R) % w], -doublebits[i]))  # (-b, -d)
        ctx.model.add_clause((alpha[(i + 2 * R) % w], -doublebits[i]))  # ( c, -d)
        # fmt: off
        ctx.model.add_clause(
            (-alpha[i], alpha[(i + R) % w], -alpha[(i + 2 * R) % w], doublebits[i]) # (-a, b, -c, d)
        )
        # fmt: on

        # constraint that must hold for non-zero prob
        ctx.model.add_clause((-beta[i], varibits[i]))
        ctx.model.add_clause((beta[i], -beta[(i + R) % w], -doublebits[i]))
        ctx.model.add_clause((-beta[i], beta[(i + R) % w], -doublebits[i]))

        # weight = sum(varibits[i] + doublebits[i] for i in range(w))
        ctx.model.add_clause((varibits[i], doublebits[i], -SUM_VAR[i]))
        ctx.model.add_clause((varibits[i], -doublebits[i], SUM_VAR[i]))
        ctx.model.add_clause((-varibits[i], doublebits[i], SUM_VAR[i]))
        ctx.model.add_clause((-varibits[i], -doublebits[i], -SUM_VAR[i]))

        ctx.objective.append((scale, SUM_VAR[i]))


def encode_rot_and(component: ROT_AND_CVL, ctx: SATContext) -> None:
    from ..core import get_context

    small_ra, wiring = _build_rot_and_rel(component)
    small_ctx = get_context(small_ra, ctx.options)
    _encode_ra_gcd_1(small_ra, (small_ctx if wiring else ctx))

    for i, wires in enumerate(wiring):
        # SMALL[v] is the i'th copy of variable v of small_sat
        SMALL = ctx.model.new_variable(name=f"SMALL{i}")
        ctx.model.append(small_ctx.model, SMALL)

        # small_ra only has identical output / input lengths
        for j, k in enumerate(wires):
            small_in = SMALL[small_ctx.IN[j]]
            small_out = SMALL[small_ctx.OUT[j]]

            ctx.model.add_clause((ctx.IN[k], -small_in))
            ctx.model.add_clause((-ctx.IN[k], small_in))

            ctx.model.add_clause((ctx.OUT[k], -small_out))
            ctx.model.add_clause((-ctx.OUT[k], small_out))

        ctx.objective.extend(
            (factor, SMALL[entry]) for factor, entry in small_ctx.objective
        )
