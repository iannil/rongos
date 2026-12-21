# RongOS Software Factory Bundle

This Bundle carries the optional factory control plane.

The Bundle contains `factoryd` and `factoryctl`. Application data, configuration, logs and runtime state stay under the paths managed by `rongos-app`.

Registration and installation use the `rongos-app` lifecycle. The Bundle does not carry install hooks or service scripts.
