r"""
Util class of CiVerLy

Contains utility functions.

EXAMPLES::


    sage: from civerly.util import int_to_vec, vec_to_int
    sage: int_to_vec(0x1234, 16)
    (0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0)
    sage: int_to_vec(0x1234, 32)
    (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0,
    0, 0, 1, 1, 0, 1, 0, 0)
    sage: type(int_to_vec(0x1234, 32))
    <class 'sage.modules.vector_mod2_dense.Vector_mod2_dense'>
    sage: vec_to_int(int_to_vec(0x1234,16)) == 0x1234
    True
    sage: int_to_vec(0x1234, 12)
    Traceback (most recent call last):
    ...
    ValueError: Input size of 4660 too large (can at most be 4096)

TESTS:

    Verify that temporary directories used in doctests are actually removed
    after cleanup, and that errors during cleanup are raised rather than
    silently suppressed::

        sage: import tempfile, shutil, os
        sage: tmpdir = tempfile.mkdtemp()
        sage: assert os.path.exists(tmpdir)    # directory exists before cleanup
        sage: shutil.rmtree(tmpdir)
        sage: os.path.exists(tmpdir)           # directory is gone after cleanup
        False
        sage: shutil.rmtree(tmpdir)            # raises without ignore_errors
        Traceback (most recent call last):
        ...
        FileNotFoundError: ...

"""

import contextlib
import hashlib
import os
import sys
import warnings
from pathlib import Path

from sage.geometry.polyhedron.constructor import Polyhedron
from sage.modules.free_module import VectorSpace
from sage.modules.free_module_element import vector
from sage.rings.finite_rings.finite_field_constructor import GF
from sage.rings.integer import Integer
from sage.rings.integer_ring import ZZ

# suppress LazyImport warnings from Polyhedron class
warnings.filterwarnings("ignore", category=UserWarning)


def vec_to_int(input_vec):
    r"""
    Converts a binary vector (see
    ``sage.modules.vector_mod2_dense.Vector_mod2_dense``
    for details) into the corresponding integer.

    INPUT:

        - ``input_vec`` -- Binary vector; Represents the input vector.

    OUTPUT: The integer represented by ``input_vec``.

    EXAMPLES::

        sage: from civerly.util import vec_to_int
        sage: hex(vec_to_int(vector(
        ....:   GF(2),
        ....:   [1, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0]
        ....: )))
        '0x4f51a'
    """
    output_num = 0  # convert to Integer
    for i in input_vec:
        output_num <<= 1
        output_num += ZZ(i)
    return output_num


def int_to_vec(input_num, size):
    r"""
    Converts an integer into the corresponding binary vector (see
    ``sage.modules.vector_mod2_dense.Vector_mod2_dense`` for details).

    INPUT:

        - ``input_num`` -- integer; Represents the integer input.

        - ``size`` -- integer; The length of the resulting vector

    OUTPUT: The binary vector representing ``input_num``.

    EXAMPLES::

        sage: from civerly.util import int_to_vec
        sage: int_to_vec(0x12340, 24)
        (0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0,
        1, 0, 0, 0, 0, 0, 0)
        sage: int_to_vec(0x12340, 16)
        Traceback (most recent call last):
        ...
        ValueError: Input size of 74560 too large (can at most be 65536)

    TESTS::

        sage: import random
        sage: from civerly.util import int_to_vec, vec_to_int
        sage: random_num = random.randint(0, (1 << 40) - 1)
        sage: vec_to_int(int_to_vec(random_num, 40)) == random_num
        True
    """
    if input_num >= (1 << size):
        raise ValueError(
            f"Input size of {input_num} too large (can at most be {1 << size})"
        )
    return vector(GF(2), size, ZZ(input_num).digits(2, padto=size)[::-1])


def hw(num):
    r"""
    Return the hamming weight of the integer ``num``.

    sage: from civerly.util import hw
    sage: hw(0x91)
    3
    sage: hw(0xff)
    8
    sage: hw([1, 0, 1, 1])
    Traceback (most recent call last):
    ...
    ValueError: Wrong input type <class 'list'>, must be int-like

    """
    if type(num) in (int, ZZ, Integer):
        return bin(num).count("1")
    else:
        raise ValueError(f"Wrong input type {type(num)}, must be int-like")


def hw_tau(n, tau):
    r"""
    Generate integers of hammingweight ``tau``.

    TESTS::

        sage: from civerly.util import hw_tau
        sage: hw_tau(3, 2)
        [3, 5, 6]
        sage: arr = hw_tau(8, 3)
        sage: len(arr) == binomial(8, 3)
        True
        sage: max(arr) < (1 << 8)
        True

    """
    assert n >= tau
    x = (1 << tau) - 1
    limit = 1 << n
    arr = []
    while x < limit:
        arr.append(x)
        rightmost_one = x & -x
        next_x = x + rightmost_one
        x = (((x ^ next_x) >> 2) // rightmost_one) | next_x
    return arr


def list_of_predecessor_vector_indices(v, num_bits):
    r"""
    Return a list of integers that encode binary vectors preceding ``v``,
    with the partial order :math:`v \prec w \iff v_i \leq w_i \forall i`.

    TESTS::

        sage: from civerly.util import list_of_predecessor_vector_indices
        sage: vec = vector(GF(2), [1, 1, 1, 0])
        sage: list_of_predecessor_vector_indices(vec, 4)
        [0, 8, 4, 12, 2, 10, 6]
        sage: list_of_predecessor_vector_indices(vec, 5)
        Traceback (most recent call last):
        ...
        AssertionError

    """
    assert num_bits <= len(v)
    set_bit_indices = [i for i in range(num_bits) if v[::-1][i] == 1]
    out = []
    for vals in range(1 << len(set_bit_indices)):
        vals_vec = list(int_to_vec(vals, len(set_bit_indices)))
        tmp = 0
        for i in range(len(set_bit_indices)):
            tmp |= int(vals_vec[i]) << set_bit_indices[i]
        out.append(tmp)
    out.remove(vec_to_int(v))
    return out


def translate_sat_clause(VAR, clause):
    r"""
    Given a clause in form of a tuple and an Iterable ``VAR``,
    translate the clause into a clause using the ``VAR`` entries.

    .. NOTE::
        This not only works for SAT clauses, but also to translate SAT
        clauses into MILP constraints.

    EXAMPLE::

        sage: from civerly.util import translate_sat_clause
        sage: VAR = [11, 22, 33, 44, 55]
        sage: clause = (1, -2, 3, -4, -5)
        sage: translate_sat_clause(VAR, clause)
        (11, -22, 33, -44, -55)
        sage: from civerly.problem import MILP_CVL
        sage: milp = MILP_CVL(maximization=False)
        sage: VAR_milp = milp.new_variable(name="VAR", binary=True)
        sage: translate_sat_clause(VAR_milp, clause)
        (x_0, -1*x_1, x_2, -1*x_3, -1*x_4)

    """
    return tuple((-1) ** ((i < 0) & 1) * VAR[abs(i) - 1] for i in clause)


def translate_milp_constraint(VAR, constr):
    r"""
    Given a MILP constraint and an Iterable of MILP variables ``VAR`` ,
    translate the constraint into a new constraint using the entries of
    ``VAR``.

    TESTS::

        sage: from civerly.util import translate_milp_constraint
        sage: from civerly.problem import MILP_CVL
        sage: milp = MILP_CVL(maximization=False)
        sage: X = milp.new_variable(name="X", binary=True)
        sage: Y = milp.new_variable(name="Y", binary=True)
        sage: constr = (-1*X[0] + 2*X[1] >= X[2])
        sage: milp.add_constraint(constr)
        sage: translate_milp_constraint(Y, milp.constraints()[0])
        -2*x_3 + x_4 + x_5 <= 0
        sage: constr
        x_2 <= -1*x_0 + 2*x_1

    Clearly these are the same constraints up to reordering and up to the
    variable indices. Due to the SageMath's naming of MILP variables, it
    might not be directly clear that x_0, x_1, x_2 do in fact correspond to
    X[0], X[1], X[2] while x_3, x_4, x_5 correspond to Y[0], Y[1], Y[2].

    """
    # the current linear term in the MILP
    summ = sum(constr[1][1][j] * VAR[constr[1][0][j]] for j in range(len(constr[1][0])))
    if constr[0] is None:
        new_constr = summ <= constr[2]
    elif constr[2] is None:
        new_constr = constr[0] <= summ
    elif constr[0] == constr[2]:
        new_constr = constr[0] == summ
    else:
        new_constr = constr[0] <= summ <= constr[2]
    return new_constr


def cache_file_stem(method, points):
    r"""
    Return the stem ``"<method>-<digest>"`` of a file that caches an
    intermediate result (e.g. inequations or a reduction MILP of a
    component model) in ``model_options.path``.

    The digest consists of the first 16 hexadecimal digits of the SHA-256
    hash of the set ``points``: the points are sorted and written with ``,``
    between coordinates and ``;`` between points. Hence, the same set of
    points always gives the same name, independent of order and container
    types, and different sets always give different names. So a cache file
    is never reused for a different input, as long as ``points`` describes
    everything the cached result depends on (e.g. the possible transitions
    of a component, or the entries of a DDT/LAT).

    INPUT:

        - ``method`` -- string; name of the modeling method, used as prefix
          (e.g. ``"espresso"``)

        - ``points`` -- iterable of iterables of integers; e.g. the possible
          transitions of a component, each given as a list of bits. To
          describe a table, pass its entries as points ``(row, column,
          entry)``, since the order of ``points`` is ignored.

    EXAMPLES::

        sage: from civerly.util import cache_file_stem
        sage: cache_file_stem("espresso", [[0, 1], [1, 0]])
        'espresso-...'
        sage: len(cache_file_stem("espresso", [[0, 1], [1, 0]]))
        25

    The order and the container types of the points do not matter::

        sage: stem = cache_file_stem("espresso", [[0, 1], [1, 0]])
        sage: stem == cache_file_stem("espresso", ((1, 0), (0, 1)))
        True

    Different sets of points (also of different lengths) give different
    names::

        sage: stem == cache_file_stem("espresso", [[0, 1], [1, 1]])
        False
        sage: x = cache_file_stem("espresso", [[0, 1], [1]])
        sage: x == cache_file_stem("espresso", [[0], [1, 1]])
        False

    Tables are passed as points ``(row, column, entry)``, so tables with
    swapped rows give different names::

        sage: t1, t2 = [[4, 0], [0, 4]], [[0, 4], [4, 0]]
        sage: p1 = [(a, b, e) for a, r in enumerate(t1) for b, e in enumerate(r)]
        sage: p2 = [(a, b, e) for a, r in enumerate(t2) for b, e in enumerate(r)]
        sage: cache_file_stem("ball", p1) == cache_file_stem("ball", p2)
        False
    """
    data = ";".join(
        ",".join(str(coordinate) for coordinate in point)
        for point in sorted(tuple(int(x) for x in point) for point in points)
    )
    digest = hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]
    return f"{method}-{digest}"


def reduction_algorithm_ST17(comp, posset, model_options, PROB=None):
    r"""
    Implements Yosuke Todos and Yu Sasakis Reduction Algorithm
    (https://link.springer.com/chapter/10.1007/978-3-319-69284-5_11),
    which models the problem of choosing a minimal subset of
    MILP-constraints as a MILP itself. Intended to be used internally.
    """
    from civerly.component import LinearLayer_CVL, SBox_CVL
    from civerly.problem import MILP_CVL

    assert isinstance(comp, (SBox_CVL, LinearLayer_CVL))

    # STEP 1:
    # use sage to generate a convex hull
    convex_hull = Polyhedron(vertices=posset)
    imposset = [
        vector(convex_hull.base_ring(), v)
        for v in VectorSpace(GF(2), convex_hull.ambient_dim())
        if v not in posset
    ]
    R_bar = [[] for _ in range(len(imposset))]
    convex_constraints = convex_hull.inequalities() + convex_hull.equations()

    # STEP 2:
    # generate and solve MILP to minimize number of constraints

    # STEP 2.1:
    # set name of the temporary file in which the reduction milp is stored.
    # The reduction milp only depends on the set of possible points.
    # ------------------------------------------------------------------------
    file_name = cache_file_stem("convex-hull-reduction", posset)
    # ------------------------------------------------------------------------
    file_mps = model_options.path / (file_name + ".mps")

    # STEP 2.2:
    # Write the reduction MILP and solve it. The solver itself handles the
    # "solution already on disk" cache check and (for an external solver)
    # aborts via :class:`ExternalSolveRequiredError` when the user must solve.
    for i_im, impossible_point in enumerate(imposset):
        for ic, constr in enumerate(convex_constraints):
            if constr.is_inequality():
                outcome = constr.eval(impossible_point) >= 0
            elif constr.is_equation():
                outcome = constr.eval(impossible_point) == 0
            if outcome is False:
                R_bar[i_im].append(ic)
    milp_to_minimize_milp = MILP_CVL(maximization=False)
    Z = milp_to_minimize_milp.new_variable(name="Z", binary=True)
    for r_arr in R_bar:
        if len(r_arr) > 0:
            milp_to_minimize_milp.add_constraint(sum([Z[r] for r in r_arr]) >= 1)
    milp_to_minimize_milp.set_objective(sum(Z))
    # suppress_output in order to not make doctests fail
    with suppress_output():
        milp_to_minimize_milp.write(file_mps)

    result = model_options.milp_solver.solve(file_mps, milp=milp_to_minimize_milp)
    results = result["assignment"]
    final_choices = []  # solution of reduction algorithm

    # STEP 3:
    # use the found solution to generate a minimal MILP that models the
    # component
    for Z_index, use in results["Z"].items():
        if use != 0:
            final_choices.append(Z_index)

    for ic, ineq in enumerate(convex_constraints):
        if ic not in final_choices:
            # Only add constraints chosen by final_choices into the MILP
            continue
        tmp_arr = []
        for i, ai in enumerate(ineq.A()):
            # assigns each of the positions in the convex-hull-vector to
            # the corresponding milp variable
            if isinstance(comp, SBox_CVL):
                if i < comp.input_length:
                    # input bits
                    tmp_arr.append(ai * comp.milp.VAR_IN[i])
                elif i < comp.input_length + comp.output_length:
                    # output bits
                    tmp_arr.append(ai * comp.milp.VAR_OUT[i - comp.input_length])
                else:
                    # probability encoding bits
                    tmp_arr.append(
                        ai * PROB[i - comp.input_length - comp.output_length]
                    )

            elif isinstance(comp, LinearLayer_CVL):
                # If we are reducing a LinearLayer_CVL-MILP
                # wordsize is set externally in
                # wordbasedcipher.add_subcipher
                if i < comp.binary_matrix.ncols() // comp.wordsize:
                    tmp_arr.append(ai * comp.milp.VAR_IN[i])
                else:
                    tmp_arr.append(
                        ai * comp.milp.VAR_OUT[i - (comp.input_length // comp.wordsize)]
                    )

        if ineq.is_inequality():
            comp.milp.add_constraint(sum(tmp_arr) + ineq.b() >= 0)
        elif ineq.is_equation():
            comp.milp.add_constraint(sum(tmp_arr) + ineq.b() == 0)
    return


def _find_path(cipher, node, path=()):
    """
    Helper function for ``translate_var``. Return the recursion path
    taken to get to ``node``.

        sage: from civerly.util import _find_path
        sage: from civerly.cipher_implementations.ascon import ASCON_CVL
        sage: ascon = ASCON_CVL(3)
        sage: node = ascon.nodes[3].nodes[2].nodes[1]
        sage: _find_path(ascon, node)
        (3, 2, 1)

    """
    from civerly.cipher import Cipher

    if id(cipher) == id(node):
        return path
    if not isinstance(cipher, Cipher):
        return None
    for i in range(len(cipher.nodes)):
        sub_path = _find_path(cipher.nodes[i], node, (*path, i))
        if sub_path is not None:
            return sub_path


def translate_var(cipher, node, local_var):
    """

    TESTS::

        sage: from civerly.cipher_implementations.craft import CRAFT_CVL
        sage: from civerly.model_options import *
        sage: import tempfile
        sage: craft = CRAFT_CVL(3)
        sage: # optional - espresso
        sage: with tempfile.TemporaryDirectory() as tmpdir:
        ....:   model_options = MODEL_OPTIONS(
        ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
        ....:     optimization=OPTIMIZATION.SAT,
        ....:     granularity=GRANULARITY.BITWISE,
        ....:     linear_layer_modeling=LINEAR_LAYER_MODELING.MORE_DUMMIES,
        ....:     sbox_modeling=SBOX_MODELING.LOGICAL_COND_ESPRESSO,
        ....:     sat_solver=SOLVER.CADICAL,
        ....:     logic_minimizer=SOLVER.ESPRESSO,
        ....:     path=Path(tmpdir))
        ....:   craft.model(model_options)
        3696 variables and 9617 clauses were written to ...
        sage: from civerly.util import translate_var
        sage: node = craft.nodes[1].nodes[1]
        sage: translate_var(craft, node, node.SAT_IN[2])
        259


    """
    index_path = _find_path(cipher, node)
    var = local_var
    # go backwards through the recursion tree
    for depth in range(1, len(index_path)):
        parent = cipher
        for index in index_path[: len(index_path) - depth]:
            parent = parent.nodes[index]
        index = index_path[-depth]
        # distinguish between SAT and MILP variable
        if isinstance(local_var, (int, Integer)):
            var = parent.inv_dictionaries_sat[index][var]
        else:
            var = parent.inv_dictionaries_milp[index][var]

    return var


def _json_default(obj):
    r"""
    Make the objects occurring in the model and the results of a cipher
    json-serializable (see :meth:`Cipher.export`). Problems are stored via
    :meth:`Problem_CVL.to_dict`, tagged with their type, which
    :func:`_json_object_hook` uses to restore them.
    """
    from civerly.problem import Problem_CVL
    from civerly.solvers import SOLVING_STATUS

    if isinstance(obj, Problem_CVL):
        return {"__problem__": type(obj).__name__, **obj.to_dict()}
    if isinstance(obj, SOLVING_STATUS):
        return {"__status__": obj.name}
    if int(obj) == obj:
        return int(obj)
    return float(obj)


def _json_object_hook(d):
    r"""
    Undo :func:`_json_default` (see :meth:`Cipher.load`): restore problems and
    solving statuses, turn numeric keys back into numbers, and the
    ``objective_bounds`` of a result back into a tuple.

    EXAMPLES::

        sage: import json
        sage: from civerly.util import _json_default, _json_object_hook
        sage: from civerly.problem import SAT_CVL
        sage: from civerly.solvers import SOLVING_STATUS
        sage: sat = SAT_CVL()
        sage: sat.add_clause((sat.VAR_IN[0], -sat.VAR_OUT[0]))
        sage: d = {"status": SOLVING_STATUS.SUCCESS, "objective_bounds": (2, 2),
        ....:      "assignment": {"X3": {int(12): 1}}, "model": sat}
        sage: s = json.dumps(d, default=_json_default)
        sage: json.loads(s, object_hook=_json_object_hook) == d
        True
    """
    from civerly.problem import MILP_CVL, SAT_CVL
    from civerly.solvers import SOLVING_STATUS

    _PROBLEM_TYPES = {cls.__name__: cls for cls in (MILP_CVL, SAT_CVL)}
    if "__problem__" in d:
        return _PROBLEM_TYPES[d["__problem__"]].from_dict(d)
    if "__status__" in d:
        return SOLVING_STATUS[d["__status__"]]
    if "objective_bounds" in d:
        d["objective_bounds"] = tuple(d["objective_bounds"])

    def key(k):
        try:
            return int(k)
        except ValueError:
            try:
                return float(k)
            except ValueError:
                return k

    return {key(k): v for k, v in d.items()}


@contextlib.contextmanager
def suppress_output():
    r"""
    Util function that suppresses any output on stdout and stderr.
    Exceptions will not be suppressed, however.

    TESTS::

        sage: from civerly.util import suppress_output
        sage: with suppress_output():
        ....:   print("This is suppressed")
        sage: with suppress_output():
        ....:   assert False
        Traceback (most recent call last):
        ...
        AssertionError
    """
    sys.stdout.flush()
    sys.stderr.flush()
    original_stdout_fd = sys.stdout.fileno()
    original_stderr_fd = sys.stderr.fileno()

    with Path(os.devnull).open("w") as devnull:
        new_stdout = os.dup(original_stdout_fd)
        new_stderr = os.dup(original_stderr_fd)
        try:
            os.dup2(devnull.fileno(), original_stdout_fd)
            os.dup2(devnull.fileno(), original_stderr_fd)
            yield
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(new_stdout, original_stdout_fd)
            os.dup2(new_stderr, original_stderr_fd)
            os.close(new_stdout)
            os.close(new_stderr)
