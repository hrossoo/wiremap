import '@testing-library/jest-dom/vitest'

// Lets a test wrap a state change in `act` without React warning that the environment
// does not support it. Harmless in the tests that run without a DOM.
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
