# Doctests 

## To Add

- all from the removed-by-setting-to-private functions
- local functions, e.g. `removes` in `_milp_bitwise` for an SBox
```py
r"""
Checks if inequation removes point
:param inequation: List of coefficients representing an
inequation
:param point: point of the form (in,out)
:return: Whether inequation removes point
"""
```

- for functions which currently do not have a test: run from a branch with an older 
  implementation + put inside the refactored version 

# Changes

- Registry update: explicit with a function call or implicit on every call
- Registry does not allow for the _both_ a SAT and a MILP function to be 
  registered as an encoding function for one component at the same time.
  - The change of the registry is a simple dict-(over)write operation,
    so the obvious solution is to pass the desired modeling either at init time
    or with model options
  - hypothetically, this would also allow to remove the `MODELING` option 
    (e.g. the CTX classes, the Variables classes etc. already 
      store the information about the used method)
    
# `problem.py` changes

- verify that variables are added properly. SAT_CVL right now inherits from 
  DIMACS, so we can still use `.var`, which is how it was done before 
  the intro of the new interface. We also have `.new_variable` method
  now which can be used as well. 
  - Consistency check
  - Are there any bugs introduced by using different methods in different places?

- [!] `SAT_CVL` is not hashable

# `espresso` and external solvers 

- runs only when a user actually uses the `espresso` modeling options,
  so should be fine if they do not have it installed
- Is it desirable to run the precomputation for `AND_CVL` without informing the 
  user? Currently, there is a file created in `/tmp/`, which is not that 
  bad, but it is probably still better to tell people that their file system
  modified

