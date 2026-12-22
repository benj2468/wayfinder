---
# wf-m0ve
title: 'feat(sim): drive node positions from a robot simulator or a recorded run'
status: draft
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T04:15:00Z
---

A live run (wf-l1ve) carries a robot's messages, but its nodes still move on paths written into the scenario. A `Mobility` fed from outside, by ROS 2 poses from Gazebo or a recorded bag or a GPS track, closes the loop: the robot's motion changes its radio, and its radio changes what the robot hears.
