<?php
declare(strict_types=1);

// Set the filter before Composer loads dependencies. Xdebug instruments files at compile time.
xdebug_set_filter(
    XDEBUG_FILTER_CODE_COVERAGE,
    XDEBUG_PATH_INCLUDE,
    [realpath(__DIR__ . '/../src') . DIRECTORY_SEPARATOR]
);
